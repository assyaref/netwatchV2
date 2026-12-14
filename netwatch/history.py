"""Persistent history in SQLite (~/.netwatch/history.db).

The live Store is in-memory only (lost on restart). This module persists
hourly aggregates per device (bytes up/down, packets, top domains),
the registry of devices ever seen, the alert log, and the router
block/unblock audit log, so history survives restarts and power outages.

Traffic is recorded in batches: the Store keeps cheap in-memory deltas
per packet and HistoryRecorder flushes them every ~30 seconds.
"""
from __future__ import annotations

import json
import sqlite3
import threading
import time

from .config import CONFIG_DIR

DB_PATH = str(CONFIG_DIR / "history.db")
HOUR = 3600


def hour_floor(ts: float) -> int:
    return int(ts // HOUR) * HOUR


_SCHEMA = """
CREATE TABLE IF NOT EXISTS traffic_hourly (
    ip TEXT NOT NULL, hour_ts INTEGER NOT NULL,
    bytes_up INTEGER NOT NULL DEFAULT 0, bytes_down INTEGER NOT NULL DEFAULT 0,
    packets INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (ip, hour_ts));
CREATE TABLE IF NOT EXISTS domain_hourly (
    ip TEXT NOT NULL, hour_ts INTEGER NOT NULL, domain TEXT NOT NULL,
    hits INTEGER NOT NULL DEFAULT 0, bytes INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (ip, hour_ts, domain));
CREATE TABLE IF NOT EXISTS seen_devices (
    ip TEXT PRIMARY KEY, first_seen REAL NOT NULL, last_seen REAL NOT NULL);
CREATE TABLE IF NOT EXISTS device_info (
    ip TEXT PRIMARY KEY, info_json TEXT NOT NULL, updated_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL,
    kind TEXT NOT NULL, ip TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT '',
    channels TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL,
    user TEXT NOT NULL DEFAULT '', action TEXT NOT NULL, ip TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT '', result TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS isp_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL,
    kind TEXT NOT NULL, interface TEXT NOT NULL DEFAULT '', gateway TEXT NOT NULL DEFAULT '',
    cause TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT '',
    latency_ms REAL, loss_pct REAL);
CREATE TABLE IF NOT EXISTS speedtests (
    id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL,
    interface TEXT NOT NULL DEFAULT '', gateway TEXT NOT NULL DEFAULT '',
    download_bps REAL, upload_bps REAL, ping_ms REAL, jitter_ms REAL,
    bytes_down INTEGER NOT NULL DEFAULT 0, bytes_up INTEGER NOT NULL DEFAULT 0,
    duration_s REAL, error TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_traffic_hour ON traffic_hourly(hour_ts);
CREATE INDEX IF NOT EXISTS idx_domain_ip_hour ON domain_hourly(ip, hour_ts);
"""


class HistoryDB:
    def __init__(self, path: str | None = None):
        self.path = path or DB_PATH
        self.conn = sqlite3.connect(self.path, check_same_thread=False, timeout=30)
        self.conn.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        with self.lock:
            self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.execute("PRAGMA synchronous=NORMAL")
            self.conn.executescript(_SCHEMA)
            self.conn.commit()

    def close(self) -> None:
        with self.lock:
            self.conn.close()

    # ---- recording -------------------------------------------------------
    def record_traffic(self, rows, ts: float | None = None) -> None:
        """rows: iterable of (ip, bytes_up, bytes_down, packets)."""
        rows = [(ip, int(up), int(down), int(pkts)) for ip, up, down, pkts in rows
                if up or down or pkts]
        if not rows:
            return
        ts = time.time() if ts is None else ts
        hour = hour_floor(ts)
        with self.lock:
            self.conn.executemany(
                """INSERT INTO traffic_hourly (ip, hour_ts, bytes_up, bytes_down, packets)
                   VALUES (?, ?, ?, ?, ?)
                   ON CONFLICT(ip, hour_ts) DO UPDATE SET
                     bytes_up = bytes_up + excluded.bytes_up,
                     bytes_down = bytes_down + excluded.bytes_down,
                     packets = packets + excluded.packets""",
                [(ip, hour, up, down, pkts) for ip, up, down, pkts in rows])
            self.conn.executemany(
                """INSERT INTO seen_devices (ip, first_seen, last_seen) VALUES (?, ?, ?)
                   ON CONFLICT(ip) DO UPDATE SET
                     first_seen = MIN(first_seen, excluded.first_seen),
                     last_seen = MAX(last_seen, excluded.last_seen)""",
                [(ip, ts, ts) for ip, *_ in rows])
            self.conn.commit()

    def record_domains(self, rows, ts: float | None = None) -> None:
        """rows: iterable of (ip, domain, hits, bytes)."""
        rows = [(ip, dom, int(h), int(b)) for ip, dom, h, b in rows if h or b]
        if not rows:
            return
        hour = hour_floor(time.time() if ts is None else ts)
        with self.lock:
            self.conn.executemany(
                """INSERT INTO domain_hourly (ip, hour_ts, domain, hits, bytes)
                   VALUES (?, ?, ?, ?, ?)
                   ON CONFLICT(ip, hour_ts, domain) DO UPDATE SET
                     hits = hits + excluded.hits, bytes = bytes + excluded.bytes""",
                [(ip, hour, dom, h, b) for ip, dom, h, b in rows])
            self.conn.commit()

    # ---- queries ---------------------------------------------------------
    def series(self, ip: str, hours: int = 24, now: float | None = None) -> list[dict]:
        hours = max(1, min(720, int(hours or 24)))
        end = hour_floor(time.time() if now is None else now)
        start = end - (hours - 1) * HOUR
        with self.lock:
            cur = self.conn.execute(
                "SELECT hour_ts, bytes_up, bytes_down, packets FROM traffic_hourly "
                "WHERE ip = ? AND hour_ts BETWEEN ? AND ?", (ip, start, end))
            by_hour = {r["hour_ts"]: r for r in cur.fetchall()}
        out = []
        for h in range(start, end + 1, HOUR):
            r = by_hour.get(h)
            out.append({"ts": h,
                        "bytes_up": int(r["bytes_up"]) if r else 0,
                        "bytes_down": int(r["bytes_down"]) if r else 0,
                        "packets": int(r["packets"]) if r else 0})
        return out

    def top_talkers(self, days: int = 7, limit: int = 20, now: float | None = None) -> list[dict]:
        days = max(1, min(90, int(days or 7)))
        since = (time.time() if now is None else now) - days * 86400
        with self.lock:
            cur = self.conn.execute(
                """SELECT ip, SUM(bytes_up) AS up, SUM(bytes_down) AS down,
                          SUM(packets) AS pkts FROM traffic_hourly
                   WHERE hour_ts >= ? GROUP BY ip
                   ORDER BY (up + down) DESC LIMIT ?""",
                (hour_floor(since), int(limit)))
            return [{"ip": r["ip"], "bytes_up": int(r["up"] or 0),
                     "bytes_down": int(r["down"] or 0),
                     "packets": int(r["pkts"] or 0)} for r in cur.fetchall()]

    def top_domains(self, ip: str | None = None, days: int = 7, limit: int = 20,
                    now: float | None = None) -> list[dict]:
        days = max(1, min(90, int(days or 7)))
        since = (time.time() if now is None else now) - days * 86400
        where = "hour_ts >= ?"
        params: list = [hour_floor(since)]
        if ip:
            where += " AND ip = ?"
            params.append(ip)
        with self.lock:
            cur = self.conn.execute(
                f"""SELECT domain, SUM(hits) AS hits, SUM(bytes) AS bytes
                    FROM domain_hourly WHERE {where}
                    GROUP BY domain ORDER BY hits DESC LIMIT ?""",
                (*params, int(limit)))
            return [{"domain": r["domain"], "hits": int(r["hits"] or 0),
                     "bytes": int(r["bytes"] or 0)} for r in cur.fetchall()]

    def status(self) -> dict:
        with self.lock:
            def one(sql):
                return self.conn.execute(sql).fetchone()[0]
            return {
                "path": self.path,
                "devices_seen": one("SELECT COUNT(*) FROM seen_devices"),
                "traffic_rows": one("SELECT COUNT(*) FROM traffic_hourly"),
                "first_hour": one("SELECT MIN(hour_ts) FROM traffic_hourly"),
                "last_hour": one("SELECT MAX(hour_ts) FROM traffic_hourly"),
                "alerts_total": one("SELECT COUNT(*) FROM alerts"),
                "audit_total": one("SELECT COUNT(*) FROM audit_log"),
            }

    def purge(self) -> None:
        """Erase traffic/domain/seen/alert/history info. The audit log is kept."""
        with self.lock:
            for tbl in ("traffic_hourly", "domain_hourly", "seen_devices", "alerts", "device_info", "isp_events", "speedtests"):
                self.conn.execute(f"DELETE FROM {tbl}")
            self.conn.commit()

    # ---- ISP / internet outage log ---------------------------------------
    def log_isp_event(self, kind: str, interface: str = "", gateway: str = "",
                      cause: str = "", detail: str = "",
                      latency_ms=None, loss_pct=None, ts: float | None = None) -> int:
        with self.lock:
            cur = self.conn.execute(
                "INSERT INTO isp_events (ts, kind, interface, gateway, cause, detail, latency_ms, loss_pct) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (time.time() if ts is None else ts, kind, interface or "", gateway or "",
                 cause or "", detail or "", latency_ms, loss_pct))
            self.conn.commit()
            return int(cur.lastrowid)

    def list_isp_events(self, limit: int = 100, days: int = 7, now: float | None = None) -> list[dict]:
        since = (time.time() if now is None else now) - max(1, int(days or 7)) * 86400
        with self.lock:
            cur = self.conn.execute(
                "SELECT * FROM isp_events WHERE ts >= ? ORDER BY id DESC LIMIT ?",
                (since, int(limit)))
            return [dict(r) for r in cur.fetchall()]

    def isp_summary(self, days: int = 7, now: float | None = None) -> dict:
        """Downtime totals per interface + failover count over the window."""
        now = time.time() if now is None else now
        days = max(1, min(30, int(days or 7)))
        since = now - days * 86400
        with self.lock:
            cur = self.conn.execute(
                "SELECT * FROM isp_events WHERE ts >= ? ORDER BY ts ASC, id ASC", (since,))
            rows = [dict(r) for r in cur.fetchall()]
        per: dict[str, dict] = {}
        failovers = 0
        for r in rows:
            name = r["interface"] or "-"
            st = per.setdefault(name, {"downtime_seconds": 0, "down_count": 0,
                                       "currently_down": False, "_down_since": None})
            if r["kind"] == "isp_failover":
                failovers += 1
            elif r["kind"] == "isp_down" and st["_down_since"] is None:
                st["_down_since"] = r["ts"]
                st["down_count"] += 1
                st["currently_down"] = True
            elif r["kind"] == "isp_up" and st["_down_since"] is not None:
                st["downtime_seconds"] += max(0, r["ts"] - st["_down_since"])
                st["_down_since"] = None
                st["currently_down"] = False
        for st in per.values():
            if st["_down_since"] is not None:
                st["downtime_seconds"] += max(0, now - st.pop("_down_since"))
            else:
                st.pop("_down_since", None)
        return {"days": days, "since": since, "failovers": failovers, "interfaces": per}

    # ---- speed tests (per-ISP last results for the Ringkasan ISP panel) ----
    def record_speedtest(self, row: dict) -> int:
        with self.lock:
            cur = self.conn.execute(
                "INSERT INTO speedtests (ts, interface, gateway, download_bps, upload_bps, "
                "ping_ms, jitter_ms, bytes_down, bytes_up, duration_s, error) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (row.get("ts") or row.get("finished_at") or time.time(),
                 row.get("interface") or "", row.get("gateway") or "",
                 row.get("download_bps"), row.get("upload_bps"),
                 row.get("ping_ms"), row.get("jitter_ms"),
                 int(row.get("bytes_down") or 0), int(row.get("bytes_up") or 0),
                 row.get("duration_s"), row.get("error") or ""))
            self.conn.commit()
            return int(cur.lastrowid)

    def latest_speedtests(self) -> dict:
        """Newest completed test per interface: {interface: row}."""
        with self.lock:
            cur = self.conn.execute(
                "SELECT * FROM speedtests ORDER BY id DESC")
            out: dict[str, dict] = {}
            for r in cur.fetchall():
                row = dict(r)
                key = row["interface"] or ""
                if key not in out:
                    out[key] = row
            return out

    def list_speedtests(self, limit: int = 20) -> list[dict]:
        with self.lock:
            cur = self.conn.execute(
                "SELECT * FROM speedtests ORDER BY id DESC LIMIT ?", (int(limit),))
            return [dict(r) for r in cur.fetchall()]

    # ---- device intelligence (passive fingerprint + router inventory) -----
    def upsert_device_info(self, rows) -> None:
        """rows: iterable of {'ip': ..., ...info fields} snapshots."""
        prepared = []
        for row in rows or []:
            row = dict(row)
            ip = row.pop("ip", None)
            if not ip:
                continue
            prepared.append((ip, json.dumps(row, ensure_ascii=False), time.time()))
        if not prepared:
            return
        with self.lock:
            self.conn.executemany(
                """INSERT INTO device_info (ip, info_json, updated_at) VALUES (?, ?, ?)
                   ON CONFLICT(ip) DO UPDATE SET
                     info_json = excluded.info_json, updated_at = excluded.updated_at""",
                prepared)
            self.conn.commit()

    def all_device_info(self) -> dict[str, dict]:
        with self.lock:
            cur = self.conn.execute("SELECT ip, info_json FROM device_info")
            out = {}
            for r in cur.fetchall():
                try:
                    out[r["ip"]] = json.loads(r["info_json"])
                except (ValueError, TypeError):
                    continue
            return out

    # ---- seen registry -----------------------------------------------------
    def all_seen(self) -> dict[str, float]:
        with self.lock:
            cur = self.conn.execute("SELECT ip, first_seen FROM seen_devices")
            return {r["ip"]: float(r["first_seen"]) for r in cur.fetchall()}

    # ---- alerts ------------------------------------------------------------
    def log_alert(self, kind: str, ip: str, detail: str, channels: str = "") -> int:
        with self.lock:
            cur = self.conn.execute(
                "INSERT INTO alerts (ts, kind, ip, detail, channels) VALUES (?, ?, ?, ?, ?)",
                (time.time(), kind, ip, detail, channels))
            self.conn.commit()
            return int(cur.lastrowid)

    def recent_alert_ts(self, kind: str, ip: str, detail: str) -> float | None:
        with self.lock:
            cur = self.conn.execute(
                "SELECT MAX(ts) FROM alerts WHERE kind = ? AND ip = ? AND detail = ?",
                (kind, ip, detail))
            v = cur.fetchone()[0]
            return float(v) if v is not None else None

    def list_alerts(self, limit: int = 100) -> list[dict]:
        with self.lock:
            cur = self.conn.execute(
                "SELECT * FROM alerts ORDER BY id DESC LIMIT ?", (int(limit),))
            return [dict(r) for r in cur.fetchall()]

    # ---- audit -------------------------------------------------------------
    def log_audit(self, user: str, action: str, ip: str, detail: str, result: str) -> int:
        with self.lock:
            cur = self.conn.execute(
                "INSERT INTO audit_log (ts, user, action, ip, detail, result) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (time.time(), user or "", action, ip or "", detail or "", result or ""))
            self.conn.commit()
            return int(cur.lastrowid)

    def list_audit(self, limit: int = 100) -> list[dict]:
        with self.lock:
            cur = self.conn.execute(
                "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (int(limit),))
            return [dict(r) for r in cur.fetchall()]


def audit(user: str, action: str, ip: str, detail: str, result: str) -> None:
    """One-shot audit insert on its own connection (used by router.py)."""
    db = HistoryDB()
    try:
        db.log_audit(user, action, ip, detail, result)
    finally:
        db.close()


class HistoryRecorder:
    """Background thread flushing Store deltas into HistoryDB every interval."""

    def __init__(self, store, db: HistoryDB, interval: float = 30):
        self.store = store
        self.db = db
        self.interval = interval
        self._stop = threading.Event()
        self.thread: threading.Thread | None = None

    def flush(self) -> None:
        traffic, domains = self.store.drain_deltas()
        if traffic:
            self.db.record_traffic(traffic)
        if domains:
            self.db.record_domains(domains)
        infos = self.store.drain_device_info()
        if infos:
            self.db.upsert_device_info(infos)

    def _loop(self) -> None:
        while not self._stop.wait(self.interval):
            try:
                self.flush()
            except Exception:
                pass  # a failed flush must never kill capture

    def start(self) -> None:
        if self.thread is None:
            self.thread = threading.Thread(target=self._loop, daemon=True, name="history-recorder")
            self.thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self.thread is not None:
            self.thread.join(timeout=self.interval + 5)
            self.thread = None
        try:
            self.flush()
        except Exception:
            pass
