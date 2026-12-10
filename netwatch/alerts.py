"""Alert rules + notifications (Telegram / email), config in ~/.netwatch/alerts.json.

Rules (evaluated by AlertsMonitor polling the Store):
  * new-device   : an IP appears that the persistent registry has never seen
                   and has neither a custom label nor a hostname.
  * bandwidth    : a device's live rate exceeds the configured threshold
                   for 2 consecutive polls (hysteresis per episode).
  * offline      : a device that was online stays silent past the offline window.
  * forbidden    : a visited domain matches the gambling / proxy-VPN lists.

Alerts are always written to the history DB alert log; notifications are
additionally sent over every configured channel (Telegram bot and/or SMTP).
Secrets (bot token, SMTP password) live in alerts.json on this machine only.
"""
from __future__ import annotations

import json
import os
import smtplib
import ssl
import threading
import time
import urllib.error
import urllib.request
from email.message import EmailMessage

from .config import CONFIG_DIR

CONFIG_FILE = CONFIG_DIR / "alerts.json"
DEDUP_SECONDS = 24 * 3600

DEFAULTS = {
    "enabled": False,
    "telegram_token": "",
    "telegram_chat_id": "",
    "smtp_host": "",
    "smtp_port": 587,
    "smtp_user": "",
    "smtp_password": "",
    "smtp_from": "",
    "smtp_to": "",
    "smtp_ssl": False,
    "bandwidth_threshold_bps": 10_000_000,  # 10 Mbps combined up+down
    "offline_minutes": 30,
}

# Domain keyword policies. Substring match on the full hostname; keep the
# lists specific to avoid obvious false positives (e.g. "qq" alone).
CATEGORY_KEYWORDS = {
    "gambling": ("judi", "slot", "toto", "casino", "kasino", "taruhan", "poker",
                 "sbobet", "maxbet", "gacor", "joker123", "bet365", "dominoqq",
                 "bola88", "win88", "situs-judi"),
    "proxy-vpn": ("vpn", "proxy", "nordvpn", "expressvpn", "protonvpn",
                  "cyberghost", "surfshark", "privateinternetaccess", "windscribe",
                  "tunnelbear", "hotspotshield", "atlasvpn", "purevpn", "outline.com"),
}


def classify_domain(domain: str) -> str | None:
    d = domain.strip(".").lower()
    for category, words in CATEGORY_KEYWORDS.items():
        if any(w in d for w in words):
            return category
    return None


def _coerce(cfg: dict) -> dict:
    out = dict(DEFAULTS)
    out.update({k: v for k, v in cfg.items() if k in DEFAULTS})
    out["enabled"] = bool(out["enabled"])
    out["smtp_ssl"] = bool(out["smtp_ssl"])
    try:
        out["smtp_port"] = max(1, min(65535, int(out["smtp_port"])))
    except (TypeError, ValueError):
        out["smtp_port"] = DEFAULTS["smtp_port"]
    try:
        out["bandwidth_threshold_bps"] = max(0, int(out["bandwidth_threshold_bps"]))
    except (TypeError, ValueError):
        out["bandwidth_threshold_bps"] = DEFAULTS["bandwidth_threshold_bps"]
    try:
        out["offline_minutes"] = max(1, min(1440, int(out["offline_minutes"])))
    except (TypeError, ValueError):
        out["offline_minutes"] = DEFAULTS["offline_minutes"]
    for k in ("telegram_token", "telegram_chat_id", "smtp_host", "smtp_user",
              "smtp_password", "smtp_from", "smtp_to"):
        out[k] = str(out[k] or "").strip()
    return out


def load_config() -> dict:
    try:
        raw = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raw = {}
    except (OSError, ValueError):
        raw = {}
    return _coerce(raw)


def save_config(updates: dict) -> dict:
    cfg = load_config()
    cfg.update({k: v for k, v in updates.items() if k in DEFAULTS})
    cfg = _coerce(cfg)
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    tmp = CONFIG_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    os.replace(tmp, CONFIG_FILE)
    return cfg


def config_view() -> dict:
    """Config for the UI: secrets replaced by *_set flags, never the values."""
    cfg = load_config()
    view = {k: v for k, v in cfg.items() if k not in ("telegram_token", "smtp_password")}
    view["telegram_token_set"] = bool(cfg["telegram_token"])
    view["smtp_password_set"] = bool(cfg["smtp_password"])
    return view


def _fmt_rate(bps: float) -> str:
    for unit, factor in (("Gbps", 1e9), ("Mbps", 1e6), ("Kbps", 1e3)):
        if bps >= factor:
            return f"{bps / factor:.1f} {unit}"
    return f"{bps:.0f} bps"


def _fmt_bytes(n: int) -> str:
    for unit in ("TB", "GB", "MB", "KB"):
        if n >= 1024:
            n, suffix = n / 1024, unit
            return f"{n:.1f} {suffix}"
    return f"{n} B"


# ---- senders ---------------------------------------------------------------

def _send_telegram(cfg: dict, text: str) -> tuple[bool, str]:
    token, chat_id = cfg["telegram_token"], cfg["telegram_chat_id"]
    if not token or not chat_id:
        return False, "Telegram belum dikonfigurasi (token/chat_id kosong)"
    req = urllib.request.Request(
        f"https://api.telegram.org/bot{token}/sendMessage",
        data=json.dumps({"chat_id": chat_id, "text": text}).encode(),
        headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            body = json.loads(resp.read().decode() or "{}")
            return bool(body.get("ok")), "" if body.get("ok") else str(body)[:200]
    except (OSError, ValueError) as e:
        return False, str(e)[:200]


def _send_email(cfg: dict, subject: str, body: str) -> tuple[bool, str]:
    host, to = cfg["smtp_host"], cfg["smtp_to"]
    if not host or not to:
        return False, "Email belum dikonfigurasi (smtp_host/smtp_to kosong)"
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = cfg["smtp_from"] or cfg["smtp_user"] or "netwatch@localhost"
    msg["To"] = to
    msg.set_content(body)
    try:
        if cfg["smtp_ssl"] or cfg["smtp_port"] == 465:
            smtp = smtplib.SMTP_SSL(host, cfg["smtp_port"], timeout=15,
                                    context=ssl.create_default_context())
        else:
            smtp = smtplib.SMTP(host, cfg["smtp_port"], timeout=15)
            try:
                smtp.starttls(context=ssl.create_default_context())
            except smtplib.SMTPException:
                pass  # server without STARTTLS: continue plain (LAN relay)
        with smtp:
            if cfg["smtp_user"]:
                smtp.login(cfg["smtp_user"], cfg["smtp_password"])
            smtp.send_message(msg)
        return True, ""
    except (OSError, smtplib.SMTPException) as e:
        return False, str(e)[:200]


def notify(cfg: dict, title: str, body: str) -> dict:
    """Send over every configured channel; returns {channel: [ok, error]}."""
    text = f"{title}\n{body}".strip()
    results = {}
    ok, err = _send_telegram(cfg, text)
    results["telegram"] = [ok, err]
    ok, err = _send_email(cfg, title, body)
    results["email"] = [ok, err]
    return results


def send_test() -> dict:
    cfg = load_config()
    results = notify(cfg, "NETWATCH test alert",
                     "This is a test notification from NETWATCH. "
                     "If you can read this, the alert channel works.")
    return {"ok": any(v[0] for v in results.values()), "results": results}


# ---- monitor ---------------------------------------------------------------

class AlertsMonitor:
    """Polls the Store and fires rules. `sender` is injectable for tests."""

    def __init__(self, store, db, interval: float = 30, sender=None):
        self.store = store
        self.db = db
        self.interval = interval
        self._sender = sender or notify
        self._stop = threading.Event()
        self.thread: threading.Thread | None = None
        self._started_at = time.time()
        self._last_poll_start = self._started_at
        self._known_at_start: set[str] | None = None
        self._checked_new: set[str] = set()
        self._bw_streak: dict[str, int] = {}
        self._bw_alerted: set[str] = set()
        self._last_online: dict[str, float] = {}
        self._seen_online: set[str] = set()
        self._offline_alerted: set[str] = set()
        self._domain_alerted: set[tuple] = set()

    # -- helpers ---------------------------------------------------------
    def _trigger(self, cfg, kind, ip, title, body, detail):
        if not cfg["enabled"]:
            return
        recent = self.db.recent_alert_ts(kind, ip, detail)
        if recent is not None and time.time() - recent < DEDUP_SECONDS:
            return
        try:
            results = self._sender(cfg, title, body)
        except Exception as e:  # sender must never kill monitoring
            results = {"error": [False, str(e)[:200]]}
        sent = ",".join(k for k, v in results.items() if v and v[0])
        self.db.log_alert(kind, ip, detail, sent)

    # -- one evaluation pass -------------------------------------------------
    def poll_once(self, now: float | None = None) -> None:
        now = time.time() if now is None else now
        cfg = load_config()
        devices = self.store.list_devices()
        names = {d["ip"]: d for d in devices}

        # new unknown device
        if self._known_at_start is None:
            self._known_at_start = set(self.db.all_seen().keys())
            self._checked_new = set(self._known_at_start)
        for d in devices:
            ip = d["ip"]
            if ip in self._checked_new:
                continue
            self._checked_new.add(ip)
            if not (d.get("label") or d.get("hostname")):
                self._trigger(
                    cfg, "new_device", ip,
                    "[NETWATCH] Device baru tidak dikenal",
                    f"IP {ip} terdeteksi pertama kali tanpa nama/hostname.\n"
                    f"MAC: {d.get('mac') or '-'}",
                    f"new unknown device mac={d.get('mac') or '-'}")

        # bandwidth threshold (2 consecutive polls) + offline tracking
        threshold = cfg["bandwidth_threshold_bps"]
        for d in devices:
            ip = d["ip"]
            self._last_online[ip] = d["last_seen"]
            if d.get("online"):
                self._seen_online.add(ip)
                self._offline_alerted.discard(ip)
            elif ip in self._seen_online and ip not in self._offline_alerted:
                # silence is measured from the device's actual last traffic,
                # not from when the monitor last happened to poll it
                silent = now - d["last_seen"]
                if silent > cfg["offline_minutes"] * 60:
                    self._offline_alerted.add(ip)
                    self._trigger(
                        cfg, "offline", ip,
                        "[NETWATCH] Device offline",
                        f"IP {ip} ({d.get('label') or d.get('hostname') or 'unknown'}) "
                        f"tidak aktif selama {int(silent // 60)} menit.",
                        f"offline for {int(silent // 60)}m")
            rate = (d.get("rate_up") or 0) + (d.get("rate_down") or 0)
            if threshold > 0 and rate > threshold:
                self._bw_streak[ip] = self._bw_streak.get(ip, 0) + 1
                if self._bw_streak[ip] >= 2 and ip not in self._bw_alerted:
                    self._bw_alerted.add(ip)
                    self._trigger(
                        cfg, "bandwidth", ip,
                        "[NETWATCH] Bandwidth melewati threshold",
                        f"IP {ip} ({d.get('label') or d.get('hostname') or 'unknown'}) "
                        f"rate {_fmt_rate(rate)} melebihi threshold {_fmt_rate(threshold)}.",
                        f"rate {_fmt_rate(rate)} > {_fmt_rate(threshold)}")
            else:
                self._bw_streak[ip] = 0
                self._bw_alerted.discard(ip)

        # forbidden domain categories (hits since last poll)
        window_start = self._last_poll_start
        with self.store.lock:
            devs = list(self.store.devices.values())
            domain_rows = [(dev.ip, s.domain, s.last) for dev in devs
                           for s in dev.domains.values()]
        for ip, domain, last in domain_rows:
            if last <= window_start:
                continue
            cat = classify_domain(domain)
            if not cat:
                continue
            key = (ip, domain, cat)
            if key in self._domain_alerted:
                continue
            self._domain_alerted.add(key)
            d = names.get(ip) or {}
            self._trigger(
                cfg, "forbidden", ip,
                "[NETWATCH] Domain kategori terlarang",
                f"IP {ip} ({d.get('label') or d.get('hostname') or 'unknown'}) "
                f"mengakses {domain} (kategori: {cat}).",
                f"{cat}:{domain}")
        self._last_poll_start = now

    # -- lifecycle -----------------------------------------------------------
    def _loop(self) -> None:
        while not self._stop.wait(self.interval):
            try:
                self.poll_once()
            except Exception:
                pass  # monitoring must survive any single bad poll

    def start(self) -> None:
        if self.thread is None:
            self.thread = threading.Thread(target=self._loop, daemon=True, name="alerts-monitor")
            self.thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self.thread is not None:
            self.thread.join(timeout=self.interval + 5)
            self.thread = None
