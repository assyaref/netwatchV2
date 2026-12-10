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


def _rest(method, path, body=None, query=None):
    """One RouterOS REST call. Returns parsed JSON ({} for empty replies)."""
    cfg = _cfg()
    if not cfg:
        raise RouterError("router not configured (missing ~/.netwatch/router.json)")
    url = f"http://{cfg['host']}/rest/{path}"
    if query:
        url += "?" + urllib.parse.urlencode(query)
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    if data:
        req.add_header("Content-Type", "application/json")
    creds = base64.b64encode(f"{cfg.get('user', '')}:{cfg.get('password', '')}".encode()).decode()
    req.add_header("Authorization", "Basic " + creds)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            raw = r.read().decode("utf-8", "ignore")
            return json.loads(raw) if raw.strip() else {}
    except urllib.error.HTTPError as e:
        detail = ""
        try:
            detail = json.loads(e.read().decode("utf-8", "ignore")).get("message", "")
        except (ValueError, AttributeError):
            pass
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
    entries = _rest("GET", "ip/firewall/address-list/print", query={"list": BLOCKED_LIST})
    if not isinstance(entries, list):
        return []
    return [{"id": e.get(".id", ""), "address": e.get("address", ""),
             "comment": e.get("comment", ""), "timeout": e.get("timeout", ""),
             "dynamic": e.get("dynamic", "")} for e in entries]


def ensure_firewall_rules() -> list[str]:
    """Guarantee drop rules referencing BLOCKED_LIST exist (forward + input)."""
    ensured = []
    for chain in ("forward", "input"):
        rules = _rest("GET", "ip/firewall/filter/print", query={"chain": chain})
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
