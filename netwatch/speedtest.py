"""Internet speed test run from the NETWATCH host (stdlib only, no extra deps).

The test measures the path this PC actually uses: ping/jitter + download +
upload against Cloudflare's public speed-test endpoints. Because all host
traffic exits via the router's *active* default route, a manual test always
measures whichever ISP is currently active. The standby ISP cannot be forced
from the host (no policy routing is touched on the router), so its capacity
is measured automatically when it becomes active through a failover
(AlertsMonitor.on_failover hook) and the last result per interface is kept
in the history DB for the Ringkasan ISP panel.

Only one test runs at a time. Progress snapshots are exposed through
SpeedTestManager.snapshot() for polling by the dashboard.
"""
from __future__ import annotations

import http.client
import os
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field

DOWN_URL = "https://speed.cloudflare.com/__down?bytes={n}"
UP_HOST = "speed.cloudflare.com"
UP_PATH = "/__up"
_USER_AGENT = "NETWATCH-SpeedTest/1.0"
_CHUNK = 25_000_000          # bytes requested per download connection
_UPLOAD_TOTAL = 50_000_000   # bytes per upload connection (aborted at deadline)
_UPLOAD_BUF = os.urandom(1024 * 1024)  # reused upload payload block


class SpeedTestBusy(Exception):
    """Raised when a test is started while another is already running."""


@dataclass
class SpeedTestConfig:
    ping_samples: int = 5
    # 2 streams by default: validated on the office link — 4 parallel streams
    # depressed the aggregate (10 Mbps) vs 1-2 streams (~28 Mbps to Cloudflare).
    workers: int = 2
    download_seconds: float = 10.0
    upload_seconds: float = 10.0
    warmup_seconds: float = 1.5   # excluded from the measured window (TCP/TLS ramp-up)


@dataclass
class Hooks:
    """Injectable test primitives (real Cloudflare traffic by default)."""
    ping_fn: object = None        # () -> list[float] ms samples
    download_worker: object = None  # (stop, deadline, counter) -> None
    upload_worker: object = None


class _Counter:
    def __init__(self):
        self._lock = threading.Lock()
        self._value = 0

    def add(self, n: int) -> None:
        with self._lock:
            self._value += n

    def get(self) -> int:
        with self._lock:
            return self._value


# ---- real traffic workers ---------------------------------------------------

def _download_worker(stop: threading.Event, deadline: float, counter: _Counter) -> None:
    while not stop.is_set() and time.monotonic() < deadline:
        try:
            req = urllib.request.Request(DOWN_URL.format(n=_CHUNK),
                                         headers={"User-Agent": _USER_AGENT})
            with urllib.request.urlopen(req, timeout=20) as resp:
                while not stop.is_set() and time.monotonic() < deadline:
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    counter.add(len(chunk))
        except Exception:
            if stop.is_set() or time.monotonic() >= deadline:
                break
            time.sleep(0.2)


def _upload_worker(stop: threading.Event, deadline: float, counter: _Counter) -> None:
    while not stop.is_set() and time.monotonic() < deadline:
        conn = http.client.HTTPSConnection(UP_HOST, 443, timeout=20)
        try:
            conn.putrequest("POST", UP_PATH, skip_accept_encoding=True)
            conn.putheader("Content-Length", str(_UPLOAD_TOTAL))
            conn.putheader("Content-Type", "application/octet-stream")
            conn.putheader("User-Agent", _USER_AGENT)
            conn.endheaders()
            sent = 0
            while sent < _UPLOAD_TOTAL and not stop.is_set() and time.monotonic() < deadline:
                n = min(len(_UPLOAD_BUF), _UPLOAD_TOTAL - sent)
                conn.send(_UPLOAD_BUF[:n])
                sent += n
                counter.add(n)
            if sent >= _UPLOAD_TOTAL and not stop.is_set():
                resp = conn.getresponse()
                resp.read()
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except Exception:
                pass
        if stop.is_set() or time.monotonic() >= deadline:
            break
        time.sleep(0.1)


def _ping_samples(count: int) -> list[float]:
    """Round-trip times over ONE warm HTTPS connection.

    Reusing the connection keeps TLS-handshake variance out of the samples,
    so ping/jitter reflect the path latency instead of handshake noise.
    """
    samples: list[float] = []
    conn: http.client.HTTPSConnection | None = None
    try:
        for _ in range(count):
            t0 = time.monotonic()
            try:
                if conn is None:
                    conn = http.client.HTTPSConnection(UP_HOST, 443, timeout=10)
                conn.request("GET", DOWN_URL.format(n=0).split(UP_HOST, 1)[-1] or "/__down?bytes=0",
                             headers={"User-Agent": _USER_AGENT})
                resp = conn.getresponse()
                resp.read()
                samples.append((time.monotonic() - t0) * 1000)
            except Exception:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass
                    conn = None
            time.sleep(0.1)
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
    return samples


def default_hooks() -> Hooks:
    return Hooks(ping_fn=_ping_samples, download_worker=_download_worker,
                 upload_worker=_upload_worker)


# ---- measurement core -------------------------------------------------------

def _sleep_or_stop(seconds: float, stop: threading.Event) -> bool:
    """Sleep up to `seconds`; return True if stopped early."""
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if stop.is_set():
            return True
        time.sleep(min(0.1, max(0.0, end - time.monotonic())))
    return stop.is_set()


def _run_phase(worker, seconds: float, warmup: float, workers: int,
               stop: threading.Event, on_live=None) -> tuple[float | None, int]:
    """Run `workers` copies of worker() for `seconds`; return (bps, total_bytes).

    Throughput is measured between the end of the warmup window and the phase
    end so TCP/TLS ramp-up does not drag the result down. Returns (None, bytes)
    when cancelled before any measurable window elapsed.
    """
    counter = _Counter()
    phase_stop = threading.Event()
    t_start = time.monotonic()
    deadline = t_start + seconds
    threads = [threading.Thread(target=worker, args=(phase_stop, deadline, counter),
                                daemon=True, name=f"speedtest-{i}")
               for i in range(max(1, workers))]
    for t in threads:
        t.start()
    warmup_at = t_start + min(warmup, seconds * 0.5)
    c0, t0 = 0, t_start
    warmup_taken = warmup <= 0
    snap_c, snap_t = 0, t_start
    cancelled = False
    while True:
        now = time.monotonic()
        if not warmup_taken and now >= warmup_at:
            c0, t0 = counter.get(), warmup_at
            snap_c, snap_t = c0, t0
            warmup_taken = True
        if on_live is not None and now > snap_t:
            c_now = counter.get()
            if now - snap_t >= 0.2:
                on_live((c_now - snap_c) * 8 / (now - snap_t) if now > snap_t else 0.0)
                snap_c, snap_t = c_now, now
        if stop.is_set():
            cancelled = True
            break
        if now >= deadline:
            break
        time.sleep(0.05)
    phase_stop.set()
    t_end = time.monotonic()
    for t in threads:
        t.join(timeout=2)
    total = counter.get()
    if cancelled and t_end <= t0:
        return None, total
    dt = t_end - t0
    if dt <= 0:
        return None, total
    return (total - c0) * 8 / dt, total


def run_speedtest(config: SpeedTestConfig | None = None, hooks: Hooks | None = None,
                  progress=None, stop: threading.Event | None = None,
                  interface: str = "", gateway: str = "",
                  settle_seconds: float = 0.0) -> dict:
    """Run one full test (ping → download → upload) and return the result dict."""
    config = config or SpeedTestConfig()
    hooks = hooks or default_hooks()
    stop = stop or threading.Event()
    started_at = time.time()
    result = {
        "interface": interface or "", "gateway": gateway or "",
        "ts": started_at, "started_at": started_at, "finished_at": None,
        "download_bps": None, "upload_bps": None, "ping_ms": None, "jitter_ms": None,
        "bytes_down": 0, "bytes_up": 0, "duration_s": None,
        "status": "error", "error": "",
    }

    def emit(**kw):
        if progress is not None:
            try:
                progress(kw)
            except Exception:
                pass  # progress reporting must never kill a running test

    if settle_seconds > 0:
        emit(phase="settle")
        if _sleep_or_stop(settle_seconds, stop):
            result.update(status="cancelled", error="tes dibatalkan")
            result["finished_at"] = time.time()
            result["duration_s"] = result["finished_at"] - started_at
            return result

    # ping / jitter
    emit(phase="ping")
    samples = hooks.ping_fn(config.ping_samples) if hooks.ping_fn else []
    samples = [s for s in (samples or []) if s is not None]
    if samples:
        result["ping_ms"] = round(min(samples), 2)
        diffs = [abs(b - a) for a, b in zip(samples, samples[1:])]
        result["jitter_ms"] = round(sum(diffs) / len(diffs), 2) if diffs else 0.0
    emit(phase="ping", ping_ms=result["ping_ms"], jitter_ms=result["jitter_ms"])

    if not stop.is_set():
        emit(phase="download")
        dl_bps, dl_bytes = _run_phase(hooks.download_worker, config.download_seconds,
                                      config.warmup_seconds, config.workers, stop,
                                      on_live=lambda bps: emit(phase="download", download_bps=bps))
        result["download_bps"] = round(dl_bps, 1) if dl_bps is not None else None
        result["bytes_down"] = dl_bytes
        emit(phase="download", download_bps=result["download_bps"])

    if not stop.is_set():
        emit(phase="upload")
        ul_bps, ul_bytes = _run_phase(hooks.upload_worker, config.upload_seconds,
                                      config.warmup_seconds, config.workers, stop,
                                      on_live=lambda bps: emit(phase="upload", upload_bps=bps))
        result["upload_bps"] = round(ul_bps, 1) if ul_bps is not None else None
        result["bytes_up"] = ul_bytes
        emit(phase="upload", upload_bps=result["upload_bps"])

    result["finished_at"] = time.time()
    result["duration_s"] = round(result["finished_at"] - started_at, 2)
    if stop.is_set():
        result.update(status="cancelled", error="tes dibatalkan")
    elif not result["download_bps"] and not result["upload_bps"]:
        result.update(status="error",
                      error="Tidak ada respons dari server speedtest — internet tidak terjangkau?")
    else:
        result["status"] = "ok"
    emit(phase="done", download_bps=result["download_bps"],
         upload_bps=result["upload_bps"], ping_ms=result["ping_ms"],
         jitter_ms=result["jitter_ms"])
    return result


# ---- single-run manager -----------------------------------------------------

class SpeedTestManager:
    """Runs one speed test at a time in a worker thread; UI polls snapshot()."""

    AUTO_THROTTLE_SECONDS = 120

    def __init__(self, on_result=None, config: SpeedTestConfig | None = None,
                 hooks: Hooks | None = None):
        self._on_result = on_result
        self._config = config
        self._hooks = hooks
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._last_auto_start = 0.0
        self._state: dict = {
            "state": "idle", "phase": "", "interface": "", "gateway": "",
            "started_at": None, "download_bps": None, "upload_bps": None,
            "ping_ms": None, "jitter_ms": None, "error": "", "auto": False,
            "result": None,
        }

    def start(self, interface: str = "", gateway: str = "", auto: bool = False,
              settle_seconds: float = 0.0) -> dict:
        with self._lock:
            if self._state["state"] == "running":
                raise SpeedTestBusy("speedtest sedang berjalan")
            now = time.time()
            if auto and now - self._last_auto_start < self.AUTO_THROTTLE_SECONDS:
                raise SpeedTestBusy("auto speedtest baru saja berjalan (throttle)")
            if auto:
                self._last_auto_start = now
            self._stop = threading.Event()
            stop = self._stop
            self._state.update(state="running", phase="settle" if settle_seconds else "ping",
                               interface=interface or "", gateway=gateway or "",
                               started_at=now, download_bps=None, upload_bps=None,
                               ping_ms=None, jitter_ms=None, error="", auto=auto)
            if self._state["result"] is not None and \
                    self._state["result"].get("interface") not in (None, interface):
                self._state["result"] = None
        self._thread = threading.Thread(
            target=self._run, args=(stop, interface, gateway, settle_seconds),
            daemon=True, name="speedtest-run")
        self._thread.start()
        return self.snapshot()

    def cancel(self) -> bool:
        with self._lock:
            if self._state["state"] != "running":
                return False
            self._stop.set()
            return True

    def _run(self, stop, interface, gateway, settle_seconds):
        def progress(kw):
            with self._lock:
                for k in ("phase", "download_bps", "upload_bps", "ping_ms", "jitter_ms"):
                    if k in kw and kw[k] is not None:
                        self._state[k] = kw[k]

        try:
            result = run_speedtest(self._config, self._hooks, progress=progress,
                                   stop=stop, interface=interface, gateway=gateway,
                                   settle_seconds=settle_seconds)
        except Exception as e:  # a crashed test must surface, not hang the UI
            result = {"interface": interface, "gateway": gateway, "ts": time.time(),
                      "started_at": time.time(), "finished_at": time.time(),
                      "download_bps": None, "upload_bps": None, "ping_ms": None,
                      "jitter_ms": None, "bytes_down": 0, "bytes_up": 0,
                      "duration_s": None, "status": "error", "error": str(e)[:300]}
        with self._lock:
            self._state["state"] = {"ok": "done", "error": "error",
                                    "cancelled": "cancelled"}.get(result["status"], "error")
            self._state["phase"] = "done"
            self._state["error"] = result.get("error") or ""
            for k in ("download_bps", "upload_bps", "ping_ms", "jitter_ms"):
                if result.get(k) is not None:
                    self._state[k] = result[k]
            if result["status"] == "ok":
                self._state["result"] = result
        if result["status"] == "ok" and self._on_result is not None:
            try:
                self._on_result(result)
            except Exception:
                pass  # persistence failure must not break the test result

    def snapshot(self) -> dict:
        with self._lock:
            snap = dict(self._state)
            if snap["started_at"] and snap["state"] == "running":
                snap["elapsed_s"] = round(time.time() - snap["started_at"], 1)
            else:
                snap["elapsed_s"] = None
            return snap


_manager: SpeedTestManager | None = None
_manager_lock = threading.Lock()


def _record_to_history(result: dict) -> None:
    from .history import HistoryDB
    db = HistoryDB()
    try:
        db.record_speedtest(result)
    finally:
        db.close()


def get_manager() -> SpeedTestManager:
    """Process-wide manager (one test at a time); results persist to history.db."""
    global _manager
    with _manager_lock:
        if _manager is None:
            _manager = SpeedTestManager(on_result=_record_to_history)
        return _manager
