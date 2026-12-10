"""Custom names/labels for IP addresses, persisted in ~/.netwatch/labels.json.

A label ("192.168.65.18" -> "Kasir-1") takes precedence over the hostname/MAC
shown in the dashboard. Setting an empty name clears the label. Reads are
cached (the device list is polled every few seconds) and invalidated by the
file's mtime; writes are atomic (tmp file + os.replace).
"""
import ipaddress
import json
import os
import threading

F = os.path.join(os.path.expanduser("~"), ".netwatch", "labels.json")
MAX_NAME_LEN = 60

_lock = threading.Lock()
_cache: dict | None = None
_cache_mtime: float | None = None


def _load() -> dict:
    global _cache, _cache_mtime
    try:
        mtime = os.stat(F).st_mtime
    except OSError:
        return {}
    with _lock:
        if _cache is not None and _cache_mtime == mtime:
            return dict(_cache)
        try:
            with open(F, encoding="utf-8") as fh:
                data = json.load(fh)
            if not isinstance(data, dict):
                data = {}
        except (OSError, ValueError):
            data = {}  # corrupt/unreadable file: start empty instead of crashing
        _cache, _cache_mtime = dict(data), mtime
        return dict(_cache)


def _save(d: dict) -> None:
    global _cache, _cache_mtime
    os.makedirs(os.path.dirname(F), exist_ok=True)
    tmp = F + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(d, fh, indent=2)
    os.replace(tmp, F)
    with _lock:
        _cache = dict(d)
        try:
            _cache_mtime = os.stat(F).st_mtime
        except OSError:
            _cache_mtime = None


def _valid_ip(ip: str) -> str:
    ip = str(ip).strip()
    addr = ipaddress.ip_address(ip)  # raises ValueError for garbage
    if addr.version != 4:
        raise ValueError(f"{ip}: only IPv4 addresses can be named")
    return str(addr)


def set_label(ip: str, name: str) -> str | None:
    """Set (or, with an empty name, clear) the custom name for an IP.

    Returns the stored name, or None if cleared. Raises ValueError on an
    invalid IP. Names are trimmed and capped at MAX_NAME_LEN chars.
    """
    ip = _valid_ip(ip)
    name = " ".join(str(name or "").split())[:MAX_NAME_LEN].strip()
    d = _load()
    if name:
        d[ip] = name
    else:
        d.pop(ip, None)
    _save(d)
    return name or None


def get_label(ip: str) -> str | None:
    return _load().get(str(ip).strip()) or None


def all_labels() -> dict:
    return _load()
