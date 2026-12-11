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
from collections import deque

from .oui import normalize_mac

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
    """Guarantee scoped drop rules referencing BLOCKED_LIST exist (forward + input).

    The matcher MUST be spelled ``src-address-list``: plain ``address-list``
    is not a filter matcher (it is the target-list parameter of
    add-*-to-address-list actions), so a drop rule created with it matches
    ALL traffic — blocking one IP then downs the whole router's internet.
    Any such broken blanket rule from older builds (our comment, action=drop,
    no src-address-list) is deleted first, the scoped rule is created with
    src-address-list, and its existence is re-verified before returning.
    """
    ensured = []
    for chain in ("forward", "input"):
        rules = _rest("GET", "ip/firewall/filter", query={"chain": chain})
        rules = rules if isinstance(rules, list) else []
        # Remove broken blanket-drop rules created by older builds.
        for r in rules:
            if r.get("action") == "drop" \
                    and str(r.get("comment") or "").startswith(RULE_COMMENT) \
                    and not r.get("src-address-list"):
                rid = str(r.get(".id") or "")
                if rid:
                    try:
                        _rest("DELETE", f"ip/firewall/filter/{urllib.parse.quote(rid, safe='*')}")
                    except RouterError:
                        pass
        def scoped(rule_list):
            return [r for r in rule_list
                    if r.get("src-address-list") == BLOCKED_LIST and r.get("action") == "drop"]
        found = scoped(rules)
        # A scoped rule left disabled by hand must be re-enabled, not duplicated.
        for r in found:
            if str(r.get("disabled", "")).lower() == "true" and r.get(".id"):
                try:
                    _rest("PATCH", f"ip/firewall/filter/{urllib.parse.quote(str(r['.id']), safe='*')}",
                          {"disabled": "false"})
                except RouterError:
                    pass
        if not found:
            _rest("POST", "ip/firewall/filter/add",
                  {"chain": chain, "action": "drop", "src-address-list": BLOCKED_LIST,
                   "comment": f"{RULE_COMMENT} ({chain})"})
            ensured.append(chain)
        # Verify a scoped rule actually exists now; never proceed on faith.
        check = _rest("GET", "ip/firewall/filter", query={"chain": chain})
        check = check if isinstance(check, list) else []
        if not scoped(check):
            raise RouterError(
                f"firewall rule {chain} dengan src-address-list={BLOCKED_LIST} tidak terverifikasi di router")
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


def _entry_ip(entry: dict) -> str:
    return str(entry.get("address", "")).strip().split("/")[0]


def _delete_entry(entry_id: str) -> bool:
    """Delete one address-list entry by .id.

    Primary form is the documented REST delete: DELETE /rest/<menu>/<id>
    (no body, 204). Older/different RouterOS builds accept the command form
    POST .../remove instead — with the REST body key '.id' (bulk form uses a
    comma-separated string), and the console-style 'numbers' key last.
    Returns True if any attempt was accepted (caller verifies by re-listing).
    """
    quoted = urllib.parse.quote(str(entry_id), safe="*")
    attempts = [
        ("DELETE", f"ip/firewall/address-list/{quoted}", None),
        ("POST", "ip/firewall/address-list/remove", {".id": str(entry_id)}),
        ("POST", "ip/firewall/address-list/remove", {"numbers": str(entry_id)}),
    ]
    for method, path, body in attempts:
        try:
            _rest(method, path, body)
            return True
        except RouterError:
            continue
    return False


def unblock_ip(ip, user: str = "operator") -> dict:
    """Remove every entry for ip from the blocked list, then VERIFY removal.

    Success is only reported after re-listing the address-list confirms the
    IP is gone, so the UI never claims a device is back online while the
    router still drops it. Already-unblocked is an (idempotent) success.
    """
    try:
        ip = _valid_ipv4(ip)
    except ValueError as e:
        _audit(user, "unblock", str(ip), "", f"invalid: {e}")
        return {"ok": False, "error": f"invalid IP address: {e}"}
    try:
        matches = [e for e in list_blocked() if _entry_ip(e) == ip]
        if not matches:
            _audit(user, "unblock", ip, "", "already unblocked")
            return {"ok": True, "ip": ip, "already": True}
        for m in matches:
            if m.get("id"):
                _delete_entry(m["id"])
        remaining = [e for e in list_blocked() if _entry_ip(e) == ip]
    except RouterError as e:
        _audit(user, "unblock", ip, "", f"error: {e}")
        return {"ok": False, "error": str(e)}
    if remaining:
        detail = ",".join(e.get("id", "?") for e in remaining)
        _audit(user, "unblock", ip, detail, "error: entry still present after delete")
        return {"ok": False, "ip": ip,
                "error": f"Entry {ip} masih ada di address-list router (id {detail}) setelah percobaan hapus — perangkat masih terblokir"}
    _audit(user, "unblock", ip, f"removed={len(matches)}", "ok")
    return {"ok": True, "ip": ip, "removed": len(matches)}


# ---------------------------------------------------------------------------
# Dual-ISP monitoring: which WAN interfaces exist, which carries the active
# default route, gateway latency/loss per ISP (pinged from the router with
# that WAN address as source), and cumulative rx/tx counters from the router.
# Results are cached for ISP_CACHE_SECONDS so polling stays cheap.
# ---------------------------------------------------------------------------
ISP_CACHE_SECONDS = 45
_isp_cache: dict = {"ts": 0.0, "data": None}
_isp_lock = threading.Lock()
_isp_prev: dict[str, tuple] = {}   # name -> (ts, rx_bytes, tx_bytes) for rate calc
_isp_hist: dict[str, deque] = {}   # name -> recent samples for sparklines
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
    try:
        resource = _rest("GET", "system/resource")
        router_uptime = str(resource.get("uptime") or "") if isinstance(resource, dict) else ""
    except RouterError as e:
        errors.append(f"system/resource: {e}")
        router_uptime = ""
    if errors and not interfaces and not addresses and not routes:
        data = {"ok": False, "error": "; ".join(errors)[:300], "errors": errors,
                "isps": [], "checked_at": now}
        with _isp_lock:
            _isp_cache.update(ts=now, data=data)
        return data

    addr_by_iface: dict[str, list[str]] = {}
    for a in addresses:
        # Skip disabled addresses (e.g. an old /29 address with flag X) so the
        # card shows the address that is actually in use.
        if a.get("interface") and str(a.get("disabled", "")).lower() != "true":
            addr_by_iface.setdefault(a["interface"], []).append(a.get("address", ""))

    _known_ifaces = {i.get("name", "") for i in interfaces}

    def iface_from_status(status) -> str:
        """Interface name embedded in a route's gateway-status string.

        Shapes seen in RouterOS REST: 'ether1-WAN reachable' (connected) and
        '103.131.238.65 via ether1-WAN reachable' (default). Prefer an exact
        known interface name token; fall back to the 'via' successor or the
        first token for connected routes.
        """
        toks = str(status or "").split()
        for tok in toks:
            if tok in _known_ifaces:
                return tok
        if "via" in toks:
            idx = toks.index("via")
            if idx + 1 < len(toks):
                return toks[idx + 1]
        if toks and not toks[0][0].isdigit() and toks[0] != "reachable":
            return toks[0]
        return ""

    connected = []  # (network, interface) for mapping a gateway IP to its egress iface
    table_by_iface: dict[str, str] = {}
    for r in routes:
        if r.get("dst-address") == "0.0.0.0/0":
            continue
        gw = (r.get("gateway") or "").strip()
        # RouterOS REST represents connected routes in two ways: gateway is
        # empty/with in-interface, or gateway itself is the interface name
        # (e.g. dst 103.131.245.32/29 gateway ether1-WAN). The latter must
        # not be skipped just because a gateway field is present.
        if gw in _known_ifaces:
            iface = gw
        elif gw:
            continue  # static route via a next-hop IP, not a connected network
        else:
            iface = (r.get("in-interface") or "").strip() or iface_from_status(r.get("gateway-status"))
        if not iface:
            continue
        table_by_iface[iface] = str(r.get("routing-table") or "main")
        try:
            connected.append((ipaddress.ip_network(r.get("dst-address", ""), strict=False), iface))
        except ValueError:
            continue

    # Fallback mapping from the interfaces' own address networks. This works
    # even if connected routes are absent from the REST route list.
    addr_networks: list[tuple] = []
    for iface_name, addrs in addr_by_iface.items():
        for addr_text in addrs:
            try:
                addr_networks.append((ipaddress.ip_network(addr_text, strict=False), iface_name))
            except ValueError:
                continue

    def iface_for_gateway(gw_ip: str) -> str:
        try:
            addr = ipaddress.ip_address(gw_ip)
        except ValueError:
            return ""
        best, best_len = "", -1
        for net, iface in connected + addr_networks:
            if iface and addr in net and net.prefixlen > best_len:
                best, best_len = iface, net.prefixlen
        return best

    default_routes = [r for r in routes if r.get("dst-address") == "0.0.0.0/0"]
    routes_by_iface: dict[str, list[dict]] = {}
    for r in default_routes:
        gw = (r.get("gateway") or "").strip()
        iface = iface_for_gateway(gw)
        if iface not in _known_ifaces:
            iface = iface_from_status(r.get("gateway-status")) or iface
        if iface:
            routes_by_iface.setdefault(iface, []).append(
                {"gateway": gw, "distance": r.get("distance", ""),
                 "routing_table": str(r.get("routing-table") or "main"),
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

    def is_lan(iface: dict) -> bool:
        name = iface.get("name", "")
        if name in routes_by_iface:
            return False
        label = f"{name} {iface.get('comment', '')}".lower()
        if "lan" in label:
            return True
        for a in addr_by_iface.get(name, []):
            try:
                if ipaddress.ip_address(a.split("/")[0]).is_private:
                    return True
            except ValueError:
                continue
        return False

    isps = []
    for iface in interfaces:
        name = iface.get("name", "")
        if iface.get("type") not in ("ether", None) and not name.startswith("ether"):
            continue
        wan = is_wan(iface)
        lan = is_lan(iface) if not wan else False
        if not wan and not lan:
            continue
        kind = "lan" if lan else "wan"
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
        running = str(iface.get("running", "")).lower() == "true"
        disabled = str(iface.get("disabled", "")).lower() == "true"
        avg_ms = ping.get("avg_ms")
        loss = ping.get("loss_pct")
        if disabled or not running:
            health, health_label = "down", "DOWN"
        elif kind == "lan":
            health, health_label = "active", "Aktif"
        elif active_routes:
            if avg_ms is None or avg_ms >= 100 or (loss is not None and loss >= 20):
                health, health_label = "degraded", "TERDEGRADASI"
            else:
                health, health_label = "active", "JALUR AKTIF"
        else:
            health, health_label = "standby", "STANDBY"
        # Rates from counter deltas between fresh fetches + sparkline history.
        prev = _isp_prev.get(name)
        rx_bps = tx_bps = None
        if prev and now > prev[0]:
            dt = now - prev[0]
            rx_bps = max(0, rx - prev[1]) * 8 / dt
            tx_bps = max(0, tx - prev[2]) * 8 / dt
        _isp_prev[name] = (now, rx, tx)
        hist = _isp_hist.setdefault(name, deque(maxlen=48))
        hist.append({"ts": now, "rx_bps": rx_bps, "tx_bps": tx_bps, "total": rx + tx})
        routing_table = ((iface_routes[0].get("routing_table") if iface_routes else None)
                         or table_by_iface.get(name) or "main")
        if kind == "lan":
            routing_table = "LAN"
        isps.append({
            "name": name, "comment": iface.get("comment", ""), "kind": kind,
            "running": running, "disabled": disabled,
            "health": health, "health_label": health_label,
            "addresses": addrs, "gateways": iface_routes,
            "gateway": gateway, "default_active": bool(active_routes),
            "routing_table": routing_table, "uptime": router_uptime,
            "rx_bytes": rx, "tx_bytes": tx,
            "rx_bps": rx_bps, "tx_bps": tx_bps, "history": list(hist),
            "ping": ping,
        })
    isps.sort(key=lambda x: (not x["default_active"], x["name"]))
    data = {"ok": True, "error": "", "errors": errors, "isps": isps,
            "router_uptime": router_uptime, "checked_at": now}
    with _isp_lock:
        _isp_cache.update(ts=now, data=data)
    return data


# ---- device inventory: DHCP leases + ARP + wireless registrations ---------
INVENTORY_CACHE_SECONDS = 120
_inv_cache: dict = {"ts": 0.0, "data": None}
_inv_lock = threading.Lock()


def _band_label(freq_mhz) -> str | None:
    try:
        f = int(freq_mhz)
    except (TypeError, ValueError):
        return None
    if 2400 <= f < 2500:
        return "2.4 GHz"
    if 5000 <= f < 6000:
        return "5 GHz"
    if 6000 <= f < 7200:
        return "6 GHz"
    return f"{f} MHz"


def device_inventory(force: bool = False) -> dict:
    """Per-IP device data from the router: DHCP leases, ARP entries, and
    wireless client registrations (Wi-Fi signal/rates/band), merged by IP/MAC.
    Cached for INVENTORY_CACHE_SECONDS; sections fail independently."""
    now = time.time()
    with _inv_lock:
        if not force and _inv_cache["data"] is not None \
                and now - _inv_cache["ts"] < INVENTORY_CACHE_SECONDS:
            return _inv_cache["data"]
    errors: list[str] = []

    def fetch(path):
        try:
            value = _rest("GET", path)
        except RouterError as e:
            errors.append(f"{path}: {e}")
            return []
        return value if isinstance(value, list) else []

    leases = fetch("ip/dhcp-server/lease")
    arps = fetch("ip/arp")
    wireless = fetch("interface/wireless/registration-table")

    by_ip: dict[str, dict] = {}

    def entry(ip: str) -> dict:
        return by_ip.setdefault(ip, {"ip": ip, "mac": None, "hostname": None,
                                     "wifi": None, "router": {}})

    for lease in leases:
        ip = str(lease.get("address") or "").strip()
        if not ip:
            continue
        e = entry(ip)
        e["mac"] = normalize_mac(lease.get("mac-address")) or e["mac"]
        e["hostname"] = lease.get("host-name") or e["hostname"]
        router_info = {
            "dhcp_status": lease.get("status"), "dhcp_server": lease.get("server"),
            "lease_comment": lease.get("comment"),
            "actual_interface": lease.get("actual-interface"),
            "dynamic": lease.get("dynamic"),
        }
        e["router"].update({k: v for k, v in router_info.items() if v not in (None, "")})
        seen_ms = _duration_ms(lease.get("last-seen"))
        if seen_ms is not None:
            e["last_seen_epoch"] = now - seen_ms / 1000

    for arp in arps:
        ip = str(arp.get("address") or "").strip()
        if not ip:
            continue
        e = entry(ip)
        if not e["mac"]:
            e["mac"] = normalize_mac(arp.get("mac-address"))
        e["router"].update({k: v for k, v in {
            "arp_interface": arp.get("interface"), "arp_dynamic": arp.get("dynamic"),
            "arp_invalid": arp.get("invalid"), "arp_published": arp.get("published"),
        }.items() if v not in (None, "")})

    wifi_by_mac: dict[str, dict] = {}
    for w in wireless:
        mac = normalize_mac(w.get("mac-address"))
        if not mac:
            continue
        signal_raw = str(w.get("signal-strength") or "")
        m = re.search(r"-?\d+", signal_raw)
        act_ms = _duration_ms(w.get("last-activity"))
        wifi_by_mac[mac] = {
            k: v for k, v in {
                "interface": w.get("interface"),
                "signal_strength": signal_raw or None,
                "signal_dbm": int(m.group()) if m else None,
                "frequency": w.get("frequency"),
                "band": _band_label(w.get("frequency")),
                "tx_rate": w.get("tx-rate"), "rx_rate": w.get("rx-rate"),
                "tx_ccq": w.get("tx-ccq"), "rx_ccq": w.get("rx-ccq"),
                "distance": w.get("distance"),
                "radio_name": w.get("radio-name"),
                "comment": w.get("comment"),
                "last_activity_epoch": (now - act_ms / 1000) if act_ms is not None else None,
            }.items() if v not in (None, "")}

    for e in by_ip.values():
        if e["mac"] and e["mac"] in wifi_by_mac:
            e["wifi"] = wifi_by_mac[e["mac"]]

    devices = [{**e, "router": e["router"]} for e in by_ip.values()]
    try:
        devices.sort(key=lambda x: ipaddress.ip_address(x["ip"]))
    except ValueError:
        devices.sort(key=lambda x: x["ip"])
    if errors and not devices:
        data = {"ok": False, "error": "; ".join(errors)[:300], "errors": errors,
                "devices": [], "checked_at": now}
    else:
        data = {"ok": True, "error": "", "errors": errors,
                "devices": devices, "checked_at": now}
    with _inv_lock:
        _inv_cache.update(ts=now, data=data)
    return data
