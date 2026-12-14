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

import html as _html
import json
import os
from datetime import datetime
import smtplib
import ssl
import threading
import time
import urllib.error
import urllib.request
from email.message import EmailMessage

from . import router as _router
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


ALLOWLIST_SUFFIXES = (
    "flightproxy.teams.microsoft.com",  # Microsoft Teams media proxy (legitimate)
    "talon-sec.com",                    # CrowdStrike Talon security proxy
)


def classify_domain(domain: str) -> str | None:
    d = domain.strip(".").lower()
    if any(d == suf or d.endswith("." + suf) for suf in ALLOWLIST_SUFFIXES):
        return None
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


def _alert_plain(title: str, summary: str, fields: list) -> str:
    lines = [title, "", summary, ""]
    if fields:
        lines.append("-" * 52)
        for label, value in fields:
            lines.append(f"{label:<18}: {value}")
        lines.append("-" * 52)
        lines.append("")
    lines += ["NETWATCH · ASSYAREF.DEV — sistem monitoring jaringan kantor",
              "Email otomatis, mohon tidak dibalas.",
              "Dashboard lokal: http://127.0.0.1:8787"]
    return "\n".join(lines)


def _alert_html(title: str, summary: str, fields: list) -> str:
    esc = _html.escape
    rows = "".join(
        f'<tr><td style="color:#829DB8;width:150px;padding:7px 10px;border-bottom:1px solid #183858;vertical-align:top">{esc(str(k))}</td>'
        f'<td style="color:#EAF4FF;padding:7px 10px;border-bottom:1px solid #183858">{esc(str(v))}</td></tr>'
        for k, v in fields)
    table = (f'<table style="border-collapse:collapse;width:100%;font-size:13px">{rows}</table>'
             if rows else "")
    summary_html = esc(summary).replace("\n", "<br>")
    return f"""<!DOCTYPE html>
<html><body style="margin:0;padding:24px;background:#050B15;font-family:Consolas,'Courier New',monospace">
<div style="max-width:560px;margin:0 auto;background:#091525;border:1px solid #183858;border-radius:10px;overflow:hidden">
  <div style="background:#0D1E32;padding:16px 20px;border-bottom:2px solid #087CC1">
    <div style="color:#00B8FF;font-size:11px;letter-spacing:.2em">NETWATCH // ALERT</div>
    <div style="color:#ffffff;font-size:18px;font-weight:bold;margin-top:4px">{esc(title)}</div>
  </div>
  <div style="padding:18px 20px">
    <p style="color:#EAF4FF;font-size:13px;line-height:1.6;margin:0 0 14px">{summary_html}</p>
    {table}
  </div>
  <div style="padding:12px 20px;border-top:1px solid #183858;color:#829DB8;font-size:11px;line-height:1.6">
    NETWATCH · <span style="color:#00B8FF;font-weight:bold">ASSYAREF.DEV</span><br>
    Email otomatis dari sistem monitoring jaringan kantor — mohon tidak dibalas.<br>
    Dashboard lokal: http://127.0.0.1:8787
  </div>
</div>
</body></html>"""


FROM_ALIAS = "NETWATCH-DURI"


def _from_header(cfg: dict) -> str:
    """From header with a friendly alias, e.g. 'NETWATCH-DURI <netwatch@zimbra...>'.

    A bare configured address (the common case: the From field holds just an
    email address) gets the alias prepended so mail clients show
    NETWATCH-DURI instead of the raw address. An already-formatted value
    ('Some Name <a@b>') is respected as-is.
    """
    raw = (cfg.get("smtp_from") or cfg.get("smtp_user") or "netwatch@localhost").strip()
    if "<" in raw and ">" in raw:
        return raw
    addr = raw if "@" in raw and " " not in raw else (cfg.get("smtp_user") or "netwatch@localhost")
    return f"{FROM_ALIAS} <{addr}>"


def _send_email(cfg: dict, subject: str, body: str, alert: dict | None = None) -> tuple[bool, str]:
    host, to = cfg["smtp_host"], cfg["smtp_to"]
    if not host or not to:
        return False, "Email belum dikonfigurasi (smtp_host/smtp_to kosong)"
    summary = (alert or {}).get("summary") or body
    fields = (alert or {}).get("fields") or []
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = _from_header(cfg)
    msg["To"] = to
    msg.set_content(_alert_plain(subject, summary, fields))
    msg.add_alternative(_alert_html(subject, summary, fields), subtype="html")
    ctx = ssl.create_default_context()
    port = cfg["smtp_port"]

    def attempt(mode: str) -> None:
        if mode == "ssl":
            smtp = smtplib.SMTP_SSL(host, port, timeout=15, context=ctx)
        else:
            smtp = smtplib.SMTP(host, port, timeout=15)
        with smtp:
            if mode == "starttls":
                smtp.starttls(context=ctx)
            if cfg["smtp_user"]:
                smtp.login(cfg["smtp_user"], cfg["smtp_password"])
            smtp.send_message(msg)

    # Try the TLS mode that matches the port first, then fall back to the
    # others on fresh connections. A port/SSL mismatch (e.g. implicit TLS
    # spoken to a plaintext STARTTLS port, or vice versa) surfaces as
    # ssl.SSLError "WRONG_VERSION_NUMBER" — a failed handshake poisons the
    # socket, so each attempt must reconnect rather than reuse it.
    if port == 465:
        modes = ["ssl", "starttls", "plain"]
    elif cfg["smtp_ssl"]:
        modes = ["starttls", "ssl", "plain"]  # SSL checkbox on a submission port = STARTTLS
    else:
        modes = ["starttls", "plain"]  # plain last: relay without TLS (LAN)
    last_err = ""
    for mode in modes:
        try:
            attempt(mode)
            return True, ""
        except smtplib.SMTPAuthenticationError as e:
            return False, f"SMTP auth failed: {e}"[:200]
        except (OSError, smtplib.SMTPException) as e:  # ssl.SSLError is an OSError
            last_err = f"{mode}: {e}"
    hint = ""
    if "WRONG_VERSION_NUMBER" in last_err or "wrong version" in last_err.lower():
        hint = " — mismatch port/SSL: port 587 pakai STARTTLS (jangan centang SSL), port 465 untuk SSL implisit"
    return False, (last_err + hint)[:220]


def notify(cfg: dict, title: str, body: str, alert: dict | None = None) -> dict:
    """Send over every configured channel; returns {channel: [ok, error]}."""
    if alert and alert.get("fields"):
        summary = alert.get("summary") or body
        field_lines = "\n".join(f"{k}: {v}" for k, v in alert["fields"])
        text = f"{title}\n{summary}\n{field_lines}".strip()
    else:
        text = f"{title}\n{body}".strip()
    results = {}
    ok, err = _send_telegram(cfg, text)
    results["telegram"] = [ok, err]
    ok, err = _send_email(cfg, title, body, alert)
    results["email"] = [ok, err]
    return results


def merged_config(overrides: dict | None = None) -> dict:
    """Saved config with optional (unsaved) form overrides applied on top."""
    cfg = load_config()
    if overrides:
        cfg.update({k: v for k, v in overrides.items() if k in DEFAULTS})
        cfg = _coerce(cfg)
    return cfg


def send_test(channel: str = "all", overrides: dict | None = None) -> dict:
    """Send a test message on one channel ('email'/'telegram') or all.

    Channels are independent: testing email never touches Telegram (and
    vice versa), so an empty Telegram config cannot block an email test.
    `overrides` lets the Settings form test values before they are saved.
    """
    channel = str(channel or "all").lower()
    if channel not in ("all", "telegram", "email"):
        channel = "all"
    cfg = merged_config(overrides)
    title = "[NETWATCH] Test alert"
    summary = "Ini pesan tes dari NETWATCH. Bila Anda menerima ini, channel alert berfungsi."
    alert = {"kind": "test", "summary": summary,
             "fields": [("Channel", channel), ("Waktu", datetime.now().strftime("%d %b %Y %H:%M:%S"))]}
    results: dict = {}
    if channel in ("all", "telegram"):
        text = _alert_plain(title, summary, alert["fields"])
        results["telegram"] = list(_send_telegram(cfg, text))
    if channel in ("all", "email"):
        results["email"] = list(_send_email(cfg, title, summary, alert))
    return {"ok": any(v[0] for v in results.values()), "channel": channel, "results": results}


# ---- ISP outage tracker -----------------------------------------------------
# Pure state machine fed with router.isp_status() snapshots: emits events on
# health transitions (down/up/degraded/recovered) and active-path changes so
# the monitor can persist them to the ISP log and notify. First observation
# only establishes the baseline (except an already-down/degraded ISP, which
# is logged immediately so an ongoing outage is on record).

def _fmt_duration(sec: float) -> str:
    sec = int(max(0, sec))
    d, rem = divmod(sec, 86400)
    h, rem = divmod(rem, 3600)
    m, s = divmod(rem, 60)
    parts = []
    if d:
        parts.append(f"{d}d")
    if h:
        parts.append(f"{h}j")
    if m:
        parts.append(f"{m}m")
    if s or not parts:
        parts.append(f"{s}s")
    return " ".join(parts)


def _isp_health(i: dict) -> str:
    if i.get("health"):
        return str(i["health"])
    running = i.get("running", True)
    if i.get("disabled") or not running:
        return "down"
    if i.get("default_active"):
        ping = i.get("ping") or {}
        avg, loss = ping.get("avg_ms"), ping.get("loss_pct")
        if avg is None or avg >= 100 or (loss is not None and loss >= 20):
            return "degraded"
        return "active"
    return "standby"


def _isp_cause(i: dict) -> str:
    if i.get("disabled"):
        return "Interface dinonaktifkan (disabled)"
    if not i.get("running", True):
        return "Link/interface tidak running — kabel, optik, atau modem/ISP mati"
    ping = i.get("ping") or {}
    if ping.get("error"):
        return f"Gateway tidak dapat di-ping: {ping['error']}"
    loss, avg = ping.get("loss_pct"), ping.get("avg_ms")
    if loss is not None and loss >= 100:
        return "Gateway tidak menjawab ping — modem/ISP putus"
    if (loss is not None and loss >= 20) or (avg is not None and avg >= 100):
        return "Kualitas jalur degradasi (latency/loss tinggi)"
    return "Normal"


class IspEventTracker:
    def __init__(self):
        self._health: dict[str, str] = {}
        self._down_since: dict[str, float] = {}
        self._active: tuple | None = None

    def observe(self, status: dict, now: float) -> list[dict]:
        if not status or not status.get("ok"):
            return []
        events: list[dict] = []
        isps = status.get("isps") or []
        for i in isps:
            name = i.get("name") or "-"
            health = _isp_health(i)
            ping = i.get("ping") or {}
            prev = self._health.get(name)
            cause = _isp_cause(i)
            base = {"interface": name, "gateway": i.get("gateway") or "",
                    "cause": cause, "latency_ms": ping.get("avg_ms"),
                    "loss_pct": ping.get("loss_pct")}
            if prev != health:
                if health == "down":
                    self._down_since[name] = now
                    events.append({**base, "kind": "isp_down",
                                   "title": "[NETWATCH] ISP DOWN",
                                   "detail": f"{name} down — {cause}",
                                   "summary": f"ISP {name} terdeteksi down. {cause}.",
                                   "fields": [("Interface", name), ("Gateway", i.get("gateway") or "-"),
                                              ("Penyebab terdeteksi", cause)]})
                elif prev == "down" and health in ("active", "standby", "degraded"):
                    since = self._down_since.pop(name, now)
                    events.append({**base, "kind": "isp_up",
                                   "title": "[NETWATCH] ISP pulih kembali",
                                   "detail": f"{name} up after {_fmt_duration(now - since)}",
                                   "summary": f"ISP {name} pulih setelah {_fmt_duration(now - since)}.",
                                   "fields": [("Interface", name), ("Gateway", i.get("gateway") or "-"),
                                              ("Downtime terdeteksi", _fmt_duration(now - since)),
                                              ("Status sekarang", health)]})
                if health == "degraded":
                    events.append({**base, "kind": "isp_degraded",
                                   "title": "[NETWATCH] ISP terdegradasi",
                                   "detail": f"{name} degraded lat={ping.get('avg_ms')}ms loss={ping.get('loss_pct')}%",
                                   "summary": f"ISP {name} terdegradasi (latency/loss tinggi).",
                                   "fields": [("Interface", name), ("Gateway", i.get("gateway") or "-"),
                                              ("Penyebab terdeteksi", cause),
                                              ("Latency", f"{ping.get('avg_ms')} ms"),
                                              ("Packet loss", f"{ping.get('loss_pct')}%")]})
                elif prev == "degraded" and health in ("active", "standby"):
                    events.append({**base, "kind": "isp_recovered",
                                   "title": "[NETWATCH] ISP pulih dari degradasi",
                                   "detail": f"{name} recovered from degraded",
                                   "summary": f"Kualitas ISP {name} kembali normal.",
                                   "fields": [("Interface", name), ("Gateway", i.get("gateway") or "-"),
                                              ("Status sekarang", health)]})
            self._health[name] = health

        active = tuple(sorted(i.get("name") for i in isps if i.get("default_active")))
        if active:
            if self._active is not None and active != self._active:
                prev_txt = " + ".join(self._active)
                cur_txt = " + ".join(active)
                gw = next((i.get("gateway") or "" for i in isps if i.get("default_active")), "")
                events.append({"kind": "isp_failover", "interface": cur_txt, "gateway": gw,
                               "cause": "Default route berpindah",
                               "detail": f"failover {prev_txt} -> {cur_txt}",
                               "latency_ms": None, "loss_pct": None,
                               "title": "[NETWATCH] Jalur ISP berpindah (failover)",
                               "summary": f"Koneksi internet kini lewat {cur_txt} (sebelumnya {prev_txt}).",
                               "fields": [("ISP aktif sekarang", cur_txt), ("Sebelumnya", prev_txt),
                                          ("Gateway aktif", gw or "-")]})
            self._active = active
        return events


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
        self._isp_active: tuple | None = None
        self._isp_tracker = IspEventTracker()
        # Optional callback invoked with the event dict on failover (wired by
        # the engine to auto-run a speed test on the newly active ISP).
        self.on_failover = None
        self._isp_was_ok = False
        self._router_down_logged = False
        self._last_inventory_poll = 0.0

    # -- helpers ---------------------------------------------------------
    def _trigger(self, cfg, kind, ip, title, body, detail, fields=None, summary=None):
        if not cfg["enabled"]:
            return
        recent = self.db.recent_alert_ts(kind, ip, detail)
        if recent is not None and time.time() - recent < DEDUP_SECONDS:
            return
        alert = {"kind": kind, "ip": ip, "fields": fields or [],
                 "summary": summary or body, "detail": detail}
        try:
            try:
                results = self._sender(cfg, title, body, alert)
            except TypeError:
                results = self._sender(cfg, title, body)  # legacy sender signature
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

        # ISP outage log + failover alerts: feed the cached isp_status into
        # the transition tracker; every transition is persisted to the ISP
        # event log and notified like other alerts.
        try:
            isp = _router.isp_status()
        except Exception:
            isp = {}
        if isp.get("ok"):
            if self._router_down_logged:
                self._router_down_logged = False
                rec = {"kind": "router_recovered", "interface": "", "gateway": "",
                       "cause": "Router dapat dihubungi kembali via REST",
                       "detail": "router reachable again", "latency_ms": None, "loss_pct": None,
                       "title": "[NETWATCH] Router MikroTik pulih kembali",
                       "summary": "Koneksi REST ke MikroTik pulih kembali.",
                       "fields": [("Status", "Router terjangkau kembali")]}
                self.db.log_isp_event(rec["kind"], rec["interface"], rec["gateway"],
                                      rec["cause"], rec["detail"])
                self._trigger(cfg, rec["kind"], "", rec["title"], rec["summary"], rec["detail"],
                              fields=rec["fields"], summary=rec["summary"])
            self._isp_was_ok = True
            for ev in self._isp_tracker.observe(isp, now):
                self.db.log_isp_event(ev["kind"], ev.get("interface", ""), ev.get("gateway", ""),
                                      ev.get("cause", ""), ev.get("detail", ""),
                                      ev.get("latency_ms"), ev.get("loss_pct"))
                self._trigger(cfg, ev["kind"], ev.get("gateway") or ev.get("interface", ""),
                              ev.get("title", "[NETWATCH] Event ISP"),
                              ev.get("summary", ""), ev.get("detail", ""),
                              fields=ev.get("fields"), summary=ev.get("summary"))
                if ev.get("kind") == "isp_failover" and self.on_failover is not None:
                    try:
                        self.on_failover(ev)
                    except Exception:
                        pass  # auto speedtest must never break monitoring
            self._isp_active = tuple(sorted(i["name"] for i in isp.get("isps", []) if i.get("default_active")))
        elif self._isp_was_ok and not self._router_down_logged:
            self._router_down_logged = True
            detail = "router unreachable via REST (www mati / jaringan putus)"
            self.db.log_isp_event("router_unreachable", "", "", "Router tidak terjangkau via REST", detail)
            self._trigger(cfg, "router_unreachable", "",
                          "[NETWATCH] Router MikroTik tidak terjangkau", detail, detail,
                          fields=[("Penyebab terdeteksi", "Koneksi REST ke router gagal (www nonaktif atau jaringan putus)")],
                          summary="Router MikroTik tidak dapat dihubungi via REST.")

        # Router inventory (DHCP/ARP/Wi-Fi) every ~2 minutes, independent of
        # alert enablement: it enriches device intelligence in the dashboard.
        if now - self._last_inventory_poll >= 120:
            self._last_inventory_poll = now
            try:
                inv = _router.device_inventory()
            except Exception:
                inv = {}
            if inv.get("ok"):
                for e in inv.get("devices", []):
                    try:
                        self.store.set_device_info(
                            e["ip"], mac=e.get("mac"), hostname=e.get("hostname"),
                            source="mikrotik", wifi=e.get("wifi"),
                            router=e.get("router"),
                            first_seen=e.get("last_seen_epoch"),
                            last_seen=e.get("last_seen_epoch"),
                            evidence=f"mikrotik:{(e.get('router') or {}).get('actual_interface') or (e.get('router') or {}).get('arp_interface') or ''}")
                    except Exception:
                        pass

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
                    f"new unknown device mac={d.get('mac') or '-'}",
                    fields=[("IP Address", ip), ("MAC Address", d.get("mac") or "-"),
                            ("Nama / Hostname", "belum ada"),
                            ("Status", "Perangkat baru terdeteksi")],
                    summary="Perangkat baru terdeteksi tanpa nama/hostname. "
                            "Beri nama di dashboard NETWATCH bila perangkat ini dikenal.")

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
                    dev_name = d.get("label") or d.get("hostname") or "unknown"
                    last_active = datetime.fromtimestamp(d["last_seen"]).strftime("%d %b %Y %H:%M:%S")
                    self._trigger(
                        cfg, "offline", ip,
                        "[NETWATCH] Device offline",
                        f"IP {ip} ({dev_name}) tidak aktif selama {int(silent // 60)} menit.",
                        f"offline for {int(silent // 60)}m",
                        fields=[("IP Address", ip), ("Perangkat", dev_name),
                                ("Terakhir aktif", last_active),
                                ("Tidak aktif selama", f"{int(silent // 60)} menit")],
                        summary=f"Perangkat {dev_name} ({ip}) sudah tidak aktif selama "
                                f"{int(silent // 60)} menit.")
            rate = (d.get("rate_up") or 0) + (d.get("rate_down") or 0)
            if threshold > 0 and rate > threshold:
                self._bw_streak[ip] = self._bw_streak.get(ip, 0) + 1
                if self._bw_streak[ip] >= 2 and ip not in self._bw_alerted:
                    self._bw_alerted.add(ip)
                    dev_name = d.get("label") or d.get("hostname") or "unknown"
                    self._trigger(
                        cfg, "bandwidth", ip,
                        "[NETWATCH] Bandwidth melewati threshold",
                        f"IP {ip} ({dev_name}) rate {_fmt_rate(rate)} "
                        f"melebihi threshold {_fmt_rate(threshold)}.",
                        f"rate {_fmt_rate(rate)} > {_fmt_rate(threshold)}",
                        fields=[("IP Address", ip), ("Perangkat", dev_name),
                                ("Rate saat ini", _fmt_rate(rate)),
                                ("↑ Upload", _fmt_rate(d.get("rate_up") or 0)),
                                ("↓ Download", _fmt_rate(d.get("rate_down") or 0)),
                                ("Threshold", _fmt_rate(threshold))],
                        summary=f"Bandwidth perangkat {dev_name} ({ip}) melewati threshold yang diatur.")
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
            dev_name = d.get("label") or d.get("hostname") or "unknown"
            cat_label = {"gambling": "Judi Online", "proxy-vpn": "Proxy / VPN"}.get(cat, cat)
            self._trigger(
                cfg, "forbidden", ip,
                "[NETWATCH] Domain kategori terlarang",
                f"IP {ip} ({dev_name}) mengakses {domain} (kategori: {cat}).",
                f"{cat}:{domain}",
                fields=[("IP Address", ip), ("Perangkat", dev_name),
                        ("Domain", domain), ("Kategori", cat_label)],
                summary=f"Perangkat {dev_name} ({ip}) mengakses domain kategori {cat_label}.")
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
