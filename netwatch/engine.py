"""Starts/stops the traffic source (live capture or demo) according to the current settings."""
from __future__ import annotations

import threading

from .config import Config, list_interfaces
from .store import Store


class Engine:
    def __init__(self, store: Store, config: Config):
        self.store = store
        self.config = config
        self.source = None
        self.history_db = None
        self.recorder = None
        self.monitor = None
        self.error: str | None = None
        self.active: dict = {}
        self.lock = threading.Lock()

    def _resolve(self, mode: str, iface: str, subnets: list[str]) -> tuple[str, list[str]]:
        if mode == "demo":
            return "", ["192.168.1.0/24"]  # simulated office network
        if not subnets:
            info = list_interfaces()
            name = iface or info["default"]
            match = next((i for i in info["interfaces"] if i["name"] == name), None)
            subnets = (match or {}).get("subnets") or []
        if not subnets:
            raise ValueError("Could not detect the office subnet automatically. Enter it in SETTINGS.")
        return iface, subnets

    def apply(self, mode: str, iface: str, subnets: list[str], clear: bool = True) -> None:
        """Switch source. Raises on failure (and leaves the engine stopped with .error set)."""
        with self.lock:
            self.stop()
            try:
                iface, subnets = self._resolve(mode, iface, subnets)
                self.store.reset(subnets, clear=clear)
                if mode == "demo":
                    from .demo import Demo
                    src = Demo(self.store)
                elif mode == "tzsp":
                    # Router (e.g. MikroTik) sniffs at the gateway and streams
                    # TZSP frames to UDP 37008 on this PC: sees every device,
                    # no local sniffing / Npcap / Admin needed.
                    from .capture import TzspSource
                    src = TzspSource(self.store)
                else:
                    from .capture import Capture
                    src = Capture(self.store, iface or None)
                src.start()
                if mode in ("live", "tzsp"):
                    # Persistent history + alert monitor (not for demo data)
                    from .alerts import AlertsMonitor
                    from .history import HistoryDB, HistoryRecorder
                    self.history_db = HistoryDB()
                    for _ip, _info in self.history_db.all_device_info().items():
                        self.store.seed_device_info(_ip, _info)
                    self.recorder = HistoryRecorder(self.store, self.history_db)
                    self.recorder.start()
                    self.monitor = AlertsMonitor(self.store, self.history_db)
                    try:
                        # Measure the newly active ISP right after a failover:
                        # this is how the standby ISP gets a real speed result.
                        from .speedtest import get_manager
                        _mgr = get_manager()

                        def _on_failover(ev, _m=_mgr):
                            name = (ev.get("interface") or "").split(" + ")[0].strip()
                            _m.start(interface=name, gateway=ev.get("gateway") or "",
                                     auto=True, settle_seconds=5)

                        self.monitor.on_failover = _on_failover
                    except Exception:
                        pass
                    self.monitor.start()
            except Exception as e:  # PermissionError, Npcap missing, bad iface, ...
                self.error = _friendly(e)
                self.active = {"mode": mode, "iface": iface, "subnets": subnets}
                raise RuntimeError(self.error) from e
            self.source, self.error = src, None
            self.active = {"mode": mode, "iface": iface, "subnets": subnets}

    def stop(self) -> None:
        if self.source is not None:
            try:
                self.source.stop()
            except Exception:
                pass
            self.source = None
        if self.monitor is not None:
            try:
                self.monitor.stop()
            except Exception:
                pass
            self.monitor = None
        if self.recorder is not None:
            try:
                self.recorder.stop()  # final flush to SQLite
            except Exception:
                pass
            self.recorder = None
        if self.history_db is not None:
            try:
                self.history_db.close()
            except Exception:
                pass
            self.history_db = None

    def meta(self) -> dict:
        mode = self.active.get("mode", "live")
        if self.error:
            label = "OFFLINE"
        elif mode == "demo":
            label = "DEMO / SIMULATION"
        elif mode == "tzsp":
            label = "TZSP / ROUTER STREAM"
        else:
            label = "LIVE CAPTURE"
        stats: dict = {}
        if self.source is not None and hasattr(self.source, "stats"):
            try:
                stats = self.source.stats()
            except Exception:
                stats = {}
        hint = None
        if not self.error and self.source is not None:
            if mode == "tzsp" and not stats.get("tzsp_packets"):
                hint = ("Waiting for TZSP stream on UDP 37008. On the MikroTik run: "
                        "/tool sniffer set streaming-enabled=yes streaming-server=<IP-PC-ini>:37008 "
                        "filter-stream=yes, then /tool sniffer start. Allow inbound UDP 37008 "
                        "in Windows Firewall.")
            elif mode == "live" and stats.get("packets", 0) >= 200 and stats.get("distinct_local", 99) <= 1:
                hint = ("Only this device is visible. On a switched network a PC only receives its own "
                        "traffic — enabling promiscuous mode does not change that. Use ROUTER TZSP mode "
                        "(MikroTik streaming, see README), port mirroring on a managed switch, or run "
                        "NETWATCH on the gateway.")
        try:
            from .alerts import load_config as _alert_cfg
            alerts_enabled = bool(_alert_cfg().get("enabled"))
        except Exception:
            alerts_enabled = False
        return {"mode": label, "iface": self.active.get("iface") or "default",
                "error": self.error, "hint": hint, "capture_stats": stats,
                "history_enabled": self.recorder is not None,
                "alerts_enabled": alerts_enabled}


def _friendly(e: Exception) -> str:
    msg = str(e) or e.__class__.__name__
    low = msg.lower()
    if isinstance(e, PermissionError) or "permission" in low or "operation not permitted" in low:
        return "Capture needs Administrator/root rights. Restart NETWATCH as Administrator, or use DEMO mode."
    if "winpcap" in low or "npcap" in low or "libpcap" in low:
        return "Npcap/libpcap is not installed (https://npcap.com). Install it, or use DEMO mode."
    if "no such device" in low or "interface" in low and "not found" in low:
        return f"Network interface not found: {msg}"
    return f"Capture failed: {msg}"
