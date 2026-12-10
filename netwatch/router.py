"""MikroTik RouterOS REST integration: block/unblock IPs via address-list.

Blocking works by putting the IP into the `netwatch_blocked` address-list.
An address-list alone does nothing, so ensure_firewall_rules() makes sure
drop rules referencing the list exist in the forward and input chains.

Temporary blocks use the address-list entry `timeout` field, so the router
itself releases the entry after the duration (even if NETWATCH is closed).
Every block/unblock attempt is written to the audit log (history DB).
"""
import base64
import ipaddress
import json
import os
import re
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

CFG = os.path.join(os.path.expanduser("~"), ".netwatch", "router.json")
BLOCKED_LIST = "netwatch_blocked"
RULE_COMMENT = "NETWATCH blocked devices"


class RouterError(Exception):
    pass


def _cfg():
    try:
        with open(CFG, encoding="utf-8") as fh:
            cfg = json.load(fh)
        return cfg if isinstance(cfg, dict) and cfg.get("host") else {}
    except (OSError, ValueError):
        return {}


def save_cfg(host, user, password):
    json.dump({"host": host, "user": user, "password": password}, open(CFG, "w"))


def _audit(user, action, ip, detail, result):
    try:
        from .history import audit
        audit(user, action, ip, detail, result)
    except Exception:
        pass  # auditing must never break blocking


def _base_url(cfg) -> str:
    """Router base URL from config host: '192.168.65.3' -> http://..., an explicit
    http(s):// prefix (e.g. https://192.168.65.3 for api-ssl) is preserved."""
    host = str(cfg.get("host", "")).strip().rstrip("/")
    if host.startswith(("http://", "https://")):
        return host
    return f"http://{host}"


def _rest(method, path, body=None, query=None):
    """One RouterOS REST call. Returns parsed JSON ({} for empty replies)."""
    cfg = _cfg()
    if not cfg:
        raise RouterError("router not configured (missing ~/.netwatch/router.json)")
    url = f"{_base_url(cfg)}/rest/{path}"
    if query:
        url += "?" + urllib.parse.urlencode(query)
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Accept", "application/json")
    if data:
        req.add_header("Content-Type", "application/json")
    creds = base64.b64encode(f"{cfg.get('user', '')}:{cfg.get('password', '')}".encode()).decode()
    req.add_header("Authorization", "Basic " + creds)
    try:
        # HTTPS (api-ssl) uses standard certificate verification: it works
        # with a properly installed router certificate matching the host.
        ctx = ssl.create_default_context() if url.startswith("https://") else None
        with urllib.request.urlopen(req, timeout=10, context=ctx) as r:
            raw = r.read().decode("utf-8", "ignore")
            return json.loads(raw) if raw.strip() else {}
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "ignore").strip() if e.fp else ""
        detail = ""
        try:
            parsed = json.loads(raw)
            detail = parsed.get("detail") or parsed.get("message") or ""
        except (ValueError, AttributeError):
            detail = " ".join(raw.split())[:160]
        raise RouterError(f"router HTTP {e.code}: {detail or e.reason}") from e
    except (OSError, ValueError) as e:
        raise RouterError(str(e)) from e


def _fmt_timeout(duration_minutes: int) -> str | None:
    """RouterOS timeout value for a duration in minutes, or None = permanent."""
    try:
        minutes = int(duration_minutes)
    except (TypeError, ValueError):
        return None
    if minutes <= 0:
        return None
    days, rem = divmod(minutes, 1440)
    hh, mm = divmod(rem, 60)
    if days:
        return f"{days}d{hh:02d}:{mm:02d}:00"
    return f"{hh:02d}:{mm:02d}:00"


def list_blocked() -> list[dict]:
    """Current entries of the blocked address-list."""
    # GET on the menu path reads records (like console print); GET .../print is rejected (400).
    entries = _rest("GET", "ip/firewall/address-list", query={"list": BLOCKED_LIST})
    if not isinstance(entries, list):
        return []
    return [{"id": e.get(".id", ""), "address": e.get("address", ""),
             "comment": e.get("comment", ""), "timeout": e.get("timeout", ""),
             "dynamic": e.get("dynamic", "")} for e in entries]


def ensure_firewall_rules() -> list[str]:
    """Guarantee drop rules referencing BLOCKED_LIST exist (forward + input)."""
    ensured = []
    for chain in ("forward", "input"):
        rules = _rest("GET", "ip/firewall/filter", query={"chain": chain})
        found = isinstance(rules, list) and any(
            r.get("address-list") == BLOCKED_LIST and r.get("action") == "drop"
            for r in rules)
        if not found:
            _rest("POST", "ip/firewall/filter/add",
                  {"chain": chain, "action": "drop", "address-list": BLOCKED_LIST,
                   "comment": f"{RULE_COMMENT} ({chain})"})
            ensured.append(chain)
    return ensured


def _valid_ipv4(ip) -> str:
    addr = ipaddress.ip_address(str(ip).strip())  # raises ValueError
    if addr.version != 4:
        raise ValueError("only IPv4 addresses can be blocked")
    return str(addr)


def block_ip(ip, user: str = "operator", duration_minutes: int = 0) -> dict:
    """Add ip to the blocked list. duration_minutes=0 blocks permanently."""
    try:
        ip = _valid_ipv4(ip)
    except ValueError as e:
        _audit(user, "block", str(ip), "", f"invalid: {e}")
        return {"ok": False, "error": f"invalid IP address: {e}"}
    timeout = _fmt_timeout(duration_minutes)
    detail = f"timeout={timeout}" if timeout else "permanent"
    try:
        ensure_firewall_rules()
        body = {"list": BLOCKED_LIST, "address": ip,
                "comment": f"NETWATCH by {user} ({detail})"}
        if timeout:
            body["timeout"] = timeout
        _rest("POST", "ip/firewall/address-list/add", body)
    except RouterError as e:
        if "already have such entry" in str(e):
            _audit(user, "block", ip, detail, "already blocked")
            return {"ok": True, "already": True, "ip": ip}
        _audit(user, "block", ip, detail, f"error: {e}")
        return {"ok": False, "error": str(e)}
    _audit(user, "block", ip, detail, "ok")
    return {"ok": True, "ip": ip, "temporary": bool(timeout),
            "timeout": timeout or ""}


def unblock_ip(ip, user: str = "operator") -> dict:
    """Remove ip from the blocked list (finds its .id, then DELETEs it)."""
    try:
        ip = _valid_ipv4(ip)
    except ValueError as e:
        _audit(user, "unblock", str(ip), "", f"invalid: {e}")
        return {"ok": False, "error": f"invalid IP address: {e}"}
    try:
        entries = list_blocked()
        match = next((e for e in entries if e["address"] == ip), None)
        if match is None:
            _audit(user, "unblock", ip, "", "not in blocked list")
            return {"ok": False, "error": "IP is not in the blocked list"}
        _rest("DELETE", "ip/firewall/address-list/remove", {"numbers": match["id"]})
    except RouterError as e:
        _audit(user, "unblock", ip, "", f"error: {e}")
        return {"ok": False, "error": str(e)}
    _audit(user, "unblock", ip, "", "ok")
    return {"ok": True, "ip": ip}


# ---------------------------------------------------------------------------
# Dual-ISP monitoring: which WAN interfaces exist, which carries the active
# default route, gateway latency/loss per ISP (pinged from the router with
# that WAN address as source), and cumulative rx/tx counters from the router.
# Results are cached for ISP_CACHE_SECONDS so polling stays cheap.
# ---------------------------------------------------------------------------
ISP_CACHE_SECONDS = 45
_isp_cache: dict = {"ts": 0.0, "data": None}
_isp_lock = threading.Lock()
_DURATION_RE = re.compile(r"(\d+(?:\.\d+)?)(us|ms|s|m)?")


def _duration_ms(value) -> float | None:
    """Parse a RouterOS duration string ('1ms234us', '10ms', '1s2ms') to ms."""
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    total = 0.0
    found = False
    for num, unit in _DURATION_RE.findall(str(value)):
        if not num:
            continue
        found = True
        n = float(num)
        total += {"us": n / 1000, "ms": n, "s": n * 1000, "m": n * 60_000, None: n}[unit or "ms"]
    return total if found else None


def _ping_stats(target: str, src: str | None = None) -> dict:
    """Ping target from the router.

    Deliberately minimal body (address + count only): extra parameters such
    as src-address/timeout are rejected with HTTP 400 by some RouterOS
    versions. For a gateway target the egress interface is already implied
    by the connected route, so no source address is needed.
    """
    body = {"address": target, "count": "3"}
    try:
        result = _rest("POST", "tool/ping", body)
    except RouterError as e:
        return {"target": target, "avg_ms": None, "loss_pct": None, "error": str(e)[:160]}
    entries = result if isinstance(result, list) else [result]
    times = [t for t in (_duration_ms(e.get("time")) for e in entries if isinstance(e, dict))
             if t is not None]
    loss = None
    for e in entries:
        if isinstance(e, dict) and e.get("loss") not in (None, ""):
            try:
                loss = float(str(e["loss"]).rstrip("%"))
            except ValueError:
                pass
    if loss is None and not times:
        loss = 100.0
    return {"target": target,
            "avg_ms": round(sum(times) / len(times), 2) if times else None,
            "loss_pct": loss, "error": ""}


def isp_status(force: bool = False) -> dict:
    """Status of each WAN/ISP interface on the configured router (cached)."""
    now = time.time()
    with _isp_lock:
        if not force and _isp_cache["data"] is not None \
                and now - _isp_cache["ts"] < ISP_CACHE_SECONDS:
            return _isp_cache["data"]
    # Each section is fetched independently: one rejected call (e.g. HTTP 400
    # on a single endpoint) must not blank the whole panel.
    errors: list[str] = []

    def fetch(path):
        try:
            value = _rest("GET", path)
        except RouterError as e:
            errors.append(f"{path}: {e}")
            return []
        return value if isinstance(value, list) else []

    interfaces = fetch("interface")
    addresses = fetch("ip/address")
    routes = fetch("ip/route")
    if errors and not interfaces and not addresses and not routes:
        data = {"ok": False, "error": "; ".join(errors)[:300], "errors": errors,
                "isps": [], "checked_at": now}
        with _isp_lock:
            _isp_cache.update(ts=now, data=data)
        return data

    addr_by_iface: dict[str, list[str]] = {}
    for a in addresses:
        if a.get("interface"):
            addr_by_iface.setdefault(a["interface"], []).append(a.get("address", ""))

    connected = []  # (network, interface) for mapping a gateway IP to its egress iface
    for r in routes:
        gw = (r.get("gateway") or "").strip()
        if gw or r.get("dst-address") == "0.0.0.0/0":
            continue
        iface = (r.get("in-interface") or "").strip()
        if not iface and r.get("gateway-status"):
            parts = str(r["gateway-status"]).split()
            iface = parts[1] if len(parts) > 1 else ""
        try:
            connected.append((ipaddress.ip_network(r.get("dst-address", ""), strict=False), iface))
        except ValueError:
            continue

    def iface_for_gateway(gw_ip: str) -> str:
        try:
            addr = ipaddress.ip_address(gw_ip)
        except ValueError:
            return ""
        best, best_len = "", -1
        for net, iface in connected:
            if addr in net and net.prefixlen > best_len:
                best, best_len = iface, net.prefixlen
        return best

    default_routes = [r for r in routes if r.get("dst-address") == "0.0.0.0/0"]
    routes_by_iface: dict[str, list[dict]] = {}
    for r in default_routes:
        gw = (r.get("gateway") or "").strip()
        iface = iface_for_gateway(gw)
        if iface:
            routes_by_iface.setdefault(iface, []).append(
                {"gateway": gw, "distance": r.get("distance", ""),
                 "active": str(r.get("active", "")).lower() == "true"})

    # If the interface fetch failed, synthesize stubs for WAN interfaces known
    # from default routes so gateway/active status is still shown.
    known_names = {i.get("name", "") for i in interfaces}
    for name in routes_by_iface:
        if name not in known_names:
            interfaces.append({"name": name, "type": "ether", "running": "true",
                               "disabled": "false", "rx-byte": "0", "tx-byte": "0"})

    def is_wan(iface: dict) -> bool:
        name = iface.get("name", "")
        label = f"{name} {iface.get('comment', '')}".lower()
        if name in routes_by_iface:
            return True
        return any(w in label for w in ("wan", "indihome", "internet", "isp"))

    isps = []
    for iface in interfaces:
        name = iface.get("name", "")
        if iface.get("type") not in ("ether", None) and not name.startswith("ether"):
            continue
        if not is_wan(iface):
            continue
        iface_routes = routes_by_iface.get(name, [])
        active_routes = [r for r in iface_routes if r["active"]]
        gateway = (active_routes or iface_routes or [{}])[0].get("gateway", "")
        addrs = addr_by_iface.get(name, [])
        src = addrs[0].split("/")[0] if addrs else None
        ping = _ping_stats(gateway, src) if gateway else \
            {"target": "", "avg_ms": None, "loss_pct": None, "error": "no default gateway"}
        try:
            rx = int(iface.get("rx-byte") or 0)
            tx = int(iface.get("tx-byte") or 0)
        except (TypeError, ValueError):
            rx = tx = 0
        isps.append({
            "name": name, "comment": iface.get("comment", ""),
            "running": str(iface.get("running", "")).lower() == "true",
            "disabled": str(iface.get("disabled", "")).lower() == "true",
            "addresses": addrs, "gateways": iface_routes,
            "gateway": gateway, "default_active": bool(active_routes),
            "rx_bytes": rx, "tx_bytes": tx, "ping": ping,
        })
    isps.sort(key=lambda x: (not x["default_active"], x["name"]))
    data = {"ok": True, "error": "", "errors": errors, "isps": isps, "checked_at": now}
    with _isp_lock:
        _isp_cache.update(ts=now, data=data)
    return data
