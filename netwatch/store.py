"""Thread-safe in-memory store of per-device network activity."""
from __future__ import annotations

import ipaddress
import threading
import time
from collections import deque
from dataclasses import dataclass, field

from . import labels as _ip_labels
from .oui import normalize_mac, vendor_for_mac

SERIES_SECONDS = 180  # bandwidth history window shown in the chart
MAX_DOMAINS = 2000
MAX_CONNS = 1500
MAX_EVENTS = 5000


def _now() -> float:
    return time.time()


@dataclass
class DomainStat:
    domain: str
    source: str
    hits: int = 0
    bytes: int = 0
    first: float = field(default_factory=_now)
    last: float = field(default_factory=_now)
    paths: deque = field(default_factory=lambda: deque(maxlen=20))


@dataclass
class ConnStat:
    proto: str
    remote_ip: str
    remote_port: int
    bytes_up: int = 0
    bytes_down: int = 0
    packets: int = 0
    first: float = field(default_factory=_now)
    last: float = field(default_factory=_now)


class Device:
    def __init__(self, ip: str):
        self.ip = ip
        self.mac: str | None = None
        self.hostname: str | None = None
        self.first_seen = _now()
        self.last_seen = self.first_seen
        self.bytes_up = 0
        self.bytes_down = 0
        self.packets = 0
        # ring buffer of [second, up, down]
        self.series: deque = deque(maxlen=SERIES_SECONDS)
        self.domains: dict[str, DomainStat] = {}
        self.conns: dict[tuple, ConnStat] = {}
        self.dns_map: dict[str, str] = {}  # remote ip -> domain
        self.protocols: dict[str, int] = {}
        # Passive device intelligence (fingerprint.py / router inventory):
        self.vendor: str | None = None
        self.os_guess: str | None = None
        self.os_confidence: int = 0
        self.device_type: str | None = None
        self.device_model: str | None = None
        self._type_strength: int = 0
        self.user_agent: str | None = None
        self.http_server: str | None = None
        self.dhcp_vendor_class: str | None = None
        self.dhcp_params: list | None = None
        self.dhcp_fingerprint: str | None = None
        self.tcp_fingerprint: str | None = None
        self.tls_fingerprint: str | None = None
        self.mdns_names: list[str] = []
        self.services: list[str] = []
        self.ssdp_server: str | None = None
        self.wifi: dict | None = None
        self.router: dict | None = None
        self.sources: list[str] = []
        self.evidence: list[str] = []
        self.info_updated_at: float | None = None

    def _bucket(self, ts: float) -> list:
        sec = int(ts)
        if self.series and self.series[-1][0] == sec:
            return self.series[-1]
        b = [sec, 0, 0]
        self.series.append(b)
        return b


class Store:
    def __init__(self, subnets: list[str]):
        self.lock = threading.RLock()
        self.subnets = [ipaddress.ip_network(s, strict=False) for s in subnets]
        self.devices: dict[str, Device] = {}
        self.events: deque = deque(maxlen=MAX_EVENTS)
        self._event_id = 0
        self.started = _now()
        self.packets_total = 0
        # Deltas for the persistent history recorder (drained periodically):
        # ip -> [bytes_up, bytes_down, packets]; (ip, domain) -> [hits, bytes]
        self._pending_traffic: dict[str, list] = {}
        self._pending_domains: dict[tuple, list] = {}
        self._pending_info: dict[str, dict] = {}
        self._seed_info: dict[str, dict] = {}

    def reset(self, subnets: list[str] | None = None, clear: bool = True) -> None:
        with self.lock:
            if subnets is not None:
                self.subnets = [ipaddress.ip_network(s, strict=False) for s in subnets]
            if clear:
                self.devices.clear()
                self.events.clear()
                self.packets_total = 0
                self._pending_traffic.clear()
                self._pending_domains.clear()
                self._pending_info.clear()
                self._seed_info.clear()

    def drain_deltas(self) -> tuple[list, list]:
        """Atomically take accumulated history deltas since the last drain."""
        with self.lock:
            traffic = [(ip, v[0], v[1], v[2]) for ip, v in self._pending_traffic.items()]
            domains = [(ip, dom, v[0], v[1]) for (ip, dom), v in self._pending_domains.items()]
            self._pending_traffic = {}
            self._pending_domains = {}
            return traffic, domains

    # ---- helpers -------------------------------------------------------
    def is_local(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr in n for n in self.subnets)

    def _dev(self, ip: str, first_seen: float | None = None,
             last_seen: float | None = None) -> Device:
        d = self.devices.get(ip)
        if d is None:
            d = Device(ip)
            if first_seen is not None:
                d.first_seen = first_seen
            if last_seen is not None:
                d.last_seen = last_seen
            self.devices[ip] = d
            seed = self._seed_info.get(ip)
            if seed:
                self._apply_snapshot(d, seed)
            self._event(ip, "device", f"New device detected on network: {ip}")
        return d

    # ---- device intelligence (passive fingerprint + router inventory) ----
    _SOURCE_STRENGTH = {"user-agent": 90, "dhcp": 85, "mikrotik": 80,
                        "mdns": 70, "ssdp": 70, "tcp-fingerprint": 60,
                        "tls-fingerprint": 30, "reverse-dns": 50, "history": 40}

    def _snapshot(self, d: Device) -> dict:
        return {
            "mac": d.mac, "hostname": d.hostname, "vendor": d.vendor,
            "os_guess": d.os_guess, "os_confidence": d.os_confidence,
            "device_type": d.device_type, "device_model": d.device_model,
            "type_strength": d._type_strength,
            "user_agent": d.user_agent, "http_server": d.http_server,
            "dhcp_vendor_class": d.dhcp_vendor_class, "dhcp_params": d.dhcp_params,
            "dhcp_fingerprint": d.dhcp_fingerprint,
            "tcp_fingerprint": d.tcp_fingerprint, "tls_fingerprint": d.tls_fingerprint,
            "mdns_names": list(d.mdns_names), "services": list(d.services),
            "ssdp_server": d.ssdp_server,
            "wifi": dict(d.wifi) if d.wifi else None,
            "router": dict(d.router) if d.router else None,
            "sources": list(d.sources), "evidence": list(d.evidence),
            "info_updated_at": d.info_updated_at,
        }

    def _apply_snapshot(self, d: Device, snap: dict) -> None:
        for key in ("mac", "hostname", "vendor", "os_guess", "device_type",
                    "device_model", "user_agent", "http_server", "dhcp_vendor_class",
                    "dhcp_params", "dhcp_fingerprint", "tcp_fingerprint",
                    "tls_fingerprint", "ssdp_server", "info_updated_at"):
            v = snap.get(key)
            if v:
                setattr(d, key, v)
        if snap.get("os_confidence"):
            d.os_confidence = int(snap["os_confidence"])
        if snap.get("type_strength"):
            d._type_strength = int(snap["type_strength"])
        for key in ("mdns_names", "services", "sources", "evidence"):
            for item in snap.get(key) or []:
                if item and item not in getattr(d, key):
                    getattr(d, key).append(item)
        if isinstance(snap.get("wifi"), dict) and snap["wifi"]:
            d.wifi = {**(d.wifi or {}), **snap["wifi"]}
        if isinstance(snap.get("router"), dict) and snap["router"]:
            d.router = {**(d.router or {}), **snap["router"]}

    def _mark_info_dirty(self, d: Device) -> None:
        d.info_updated_at = _now()
        self._pending_info[d.ip] = self._snapshot(d)

    def seed_device_info(self, ip: str, info: dict) -> None:
        """Remember persisted info for an IP; applied now or on first sight."""
        if not ip or not isinstance(info, dict):
            return
        with self.lock:
            self._seed_info[ip] = dict(info)
            d = self.devices.get(ip)
            if d is not None:
                self._apply_snapshot(d, info)

    def drain_device_info(self) -> list[dict]:
        with self.lock:
            out = [{"ip": ip, **snap} for ip, snap in self._pending_info.items()]
            self._pending_info = {}
            return out

    def set_device_info(self, ip: str, *, mac=None, hostname=None, vendor=None,
                        os_guess=None, os_confidence=0, device_type=None,
                        device_model=None, user_agent=None, http_server=None,
                        dhcp_vendor_class=None, dhcp_params=None,
                        dhcp_fingerprint=None, tcp_fingerprint=None,
                        tls_fingerprint=None, mdns_name=None, mdns_names=None,
                        service=None, services=None, ssdp_server=None,
                        wifi=None, router=None, source=None, evidence=None,
                        first_seen=None, last_seen=None) -> None:
        """Merge passive/router observations into a device's intelligence fields."""
        if not ip:
            return
        with self.lock:
            d = self._dev(ip, first_seen=first_seen, last_seen=last_seen)
            changed = False
            strength = self._SOURCE_STRENGTH.get(str(source or ""), 50)

            def setf(field, value):
                nonlocal changed
                if value and getattr(d, field) != value:
                    setattr(d, field, value)
                    changed = True

            norm_mac = normalize_mac(mac)
            if norm_mac and norm_mac != d.mac:
                d.mac = norm_mac
                changed = True
                setf("vendor", vendor_for_mac(norm_mac))
            if hostname and hostname != d.hostname:
                d.hostname = hostname
                self._event(ip, "device", f"Hostname identified: {hostname}")
                changed = True
            setf("vendor", vendor)
            if not d.vendor and d.mac:
                setf("vendor", vendor_for_mac(d.mac))
            if os_guess:
                conf = int(os_confidence or 0)
                if conf >= d.os_confidence or not d.os_guess:
                    if d.os_guess != os_guess or d.os_confidence != conf:
                        d.os_guess, d.os_confidence = os_guess, conf
                        changed = True
            if device_type and strength >= d._type_strength:
                if d.device_type != device_type:
                    d.device_type = device_type
                    changed = True
                d._type_strength = max(d._type_strength, strength)
            if device_model and (strength >= d._type_strength or not d.device_model):
                setf("device_model", device_model)
            setf("user_agent", user_agent)
            setf("http_server", http_server)
            setf("dhcp_vendor_class", dhcp_vendor_class)
            if dhcp_params and d.dhcp_params != list(dhcp_params):
                d.dhcp_params = list(dhcp_params)
                changed = True
            setf("dhcp_fingerprint", dhcp_fingerprint)
            setf("tcp_fingerprint", tcp_fingerprint)
            setf("tls_fingerprint", tls_fingerprint)
            setf("ssdp_server", ssdp_server)
            for lst, vals in ((d.mdns_names, [mdns_name, *(mdns_names or [])]),
                              (d.services, [service, *(services or [])])):
                for v in vals or []:
                    if v and v not in lst:
                        lst.append(v)
                        changed = True
            if isinstance(wifi, dict) and wifi:
                merged = {**(d.wifi or {}), **{k: v for k, v in wifi.items() if v is not None}}
                if merged != d.wifi:
                    d.wifi = merged
                    changed = True
            if isinstance(router, dict) and router:
                merged_r = {**(d.router or {}), **{k: v for k, v in router.items() if v is not None}}
                if merged_r != d.router:
                    d.router = merged_r
                    changed = True
            if source and source not in d.sources:
                d.sources.append(source)
                changed = True
            ev_list = [evidence] if isinstance(evidence, str) else list(evidence or [])
            for ev in ev_list:
                if ev and ev not in d.evidence:
                    d.evidence.append(str(ev)[:200])
                    changed = True
            d.evidence = d.evidence[-20:]
            if changed:
                self._mark_info_dirty(d)

    def _event(self, ip: str, kind: str, msg: str) -> None:
        self._event_id += 1
        self.events.append({"id": self._event_id, "ts": _now(), "ip": ip, "kind": kind, "msg": msg})

    # ---- ingestion -----------------------------------------------------
    def add_traffic(self, local_ip: str, direction: str, nbytes: int, remote_ip: str,
                    remote_port: int, proto: str, mac: str | None = None) -> None:
        """direction: 'up' (device -> remote) or 'down' (remote -> device)."""
        with self.lock:
            self.packets_total += 1
            d = self._dev(local_ip)
            ts = _now()
            d.last_seen = ts
            d.packets += 1
            norm_mac = normalize_mac(mac)
            mac_changed = bool(norm_mac and d.mac != norm_mac)
            if mac_changed:
                d.mac = norm_mac
                vend = vendor_for_mac(norm_mac)
                if vend and vend != d.vendor:
                    d.vendor = vend
                    mac_changed = True
            b = d._bucket(ts)
            if direction == "up":
                d.bytes_up += nbytes
                b[1] += nbytes
            else:
                d.bytes_down += nbytes
                b[2] += nbytes
            pend = self._pending_traffic.setdefault(local_ip, [0, 0, 0])
            pend[0 if direction == "up" else 1] += nbytes
            pend[2] += 1
            label = _proto_label(proto, remote_port)
            d.protocols[label] = d.protocols.get(label, 0) + nbytes

            key = (proto, remote_ip, remote_port)
            c = d.conns.get(key)
            if c is None:
                if len(d.conns) >= MAX_CONNS:
                    oldest = min(d.conns, key=lambda k: d.conns[k].last)
                    del d.conns[oldest]
                c = ConnStat(proto, remote_ip, remote_port)
                d.conns[key] = c
            c.packets += 1
            c.last = ts
            if direction == "up":
                c.bytes_up += nbytes
            else:
                c.bytes_down += nbytes

            dom = d.dns_map.get(remote_ip)
            if dom and dom in d.domains:
                d.domains[dom].bytes += nbytes
                dp = self._pending_domains.setdefault((local_ip, dom), [0, 0])
                dp[1] += nbytes
            if mac_changed:
                self._mark_info_dirty(d)

    def add_domain(self, local_ip: str, domain: str, source: str, path: str | None = None,
                   remote_ip: str | None = None) -> None:
        domain = domain.strip(".").lower()
        if not domain or _is_noise(domain):
            return
        with self.lock:
            d = self._dev(local_ip)
            ts = _now()
            d.last_seen = ts
            s = d.domains.get(domain)
            if s is None:
                if len(d.domains) >= MAX_DOMAINS:
                    oldest = min(d.domains, key=lambda k: d.domains[k].last)
                    del d.domains[oldest]
                s = DomainStat(domain, source)
                d.domains[domain] = s
                self._event(local_ip, source, f"{source.upper()} → {domain}")
            elif ts - s.last > 60:
                self._event(local_ip, source, f"{source.upper()} → {domain}")
            s.hits += 1
            s.last = ts
            self._pending_domains.setdefault((local_ip, domain), [0, 0])[0] += 1
            if source != "dns":
                s.source = source  # SNI/HTTP are stronger evidence than a DNS lookup
            if path:
                s.paths.append(path)
                self._event(local_ip, "http", f"HTTP GET http://{domain}{path}")
            if remote_ip:
                d.dns_map[remote_ip] = domain

    def map_dns(self, local_ip: str, remote_ip: str, domain: str) -> None:
        with self.lock:
            d = self._dev(local_ip)
            d.dns_map[remote_ip] = domain.strip(".").lower()

    def set_hostname(self, ip: str, hostname: str) -> None:
        with self.lock:
            d = self._dev(ip)
            if hostname and d.hostname != hostname:
                d.hostname = hostname
                self._event(ip, "device", f"Hostname identified: {hostname}")
                self._mark_info_dirty(d)

    # ---- queries -------------------------------------------------------
    def _rate(self, d: Device, window: int = 5) -> tuple[float, float]:
        cutoff = int(_now()) - window
        up = sum(b[1] for b in d.series if b[0] > cutoff)
        down = sum(b[2] for b in d.series if b[0] > cutoff)
        return up / window, down / window

    def summary(self, d: Device) -> dict:
        up, down = self._rate(d)
        return {
            "ip": d.ip, "mac": d.mac, "hostname": d.hostname,
            "label": _ip_labels.get_label(d.ip),
            "vendor": d.vendor, "os_guess": d.os_guess,
            "os_confidence": d.os_confidence,
            "device_type": d.device_type, "device_model": d.device_model,
            "user_agent": d.user_agent, "http_server": d.http_server,
            "dhcp_vendor_class": d.dhcp_vendor_class, "dhcp_params": d.dhcp_params,
            "dhcp_fingerprint": d.dhcp_fingerprint,
            "tcp_fingerprint": d.tcp_fingerprint, "tls_fingerprint": d.tls_fingerprint,
            "mdns_names": list(d.mdns_names), "services": list(d.services),
            "ssdp_server": d.ssdp_server, "wifi": dict(d.wifi) if d.wifi else None,
            "router": dict(d.router) if d.router else None,
            "sources": list(d.sources), "evidence": list(d.evidence),
            "info_updated_at": d.info_updated_at,
            "first_seen": d.first_seen, "last_seen": d.last_seen,
            "bytes_up": d.bytes_up, "bytes_down": d.bytes_down, "packets": d.packets,
            "rate_up": up, "rate_down": down, "domains": len(d.domains),
            "online": _now() - d.last_seen < 120,
        }

    def list_devices(self) -> list[dict]:
        with self.lock:
            out = [self.summary(d) for d in self.devices.values()]
        out.sort(key=lambda x: ipaddress.ip_address(x["ip"]))
        return out

    def device_detail(self, ip: str) -> dict | None:
        with self.lock:
            d = self.devices.get(ip)
            if d is None:
                return None
            now = int(_now())
            series_map = {b[0]: b for b in d.series}
            series = [[s, *(series_map.get(s, [s, 0, 0])[1:])] for s in range(now - 119, now + 1)]
            domains = sorted(d.domains.values(), key=lambda s: s.last, reverse=True)
            conns = sorted(d.conns.values(), key=lambda c: c.bytes_up + c.bytes_down, reverse=True)[:200]
            return {
                **self.summary(d),
                "series": series,
                "protocols": sorted(d.protocols.items(), key=lambda kv: kv[1], reverse=True)[:12],
                "sites": [{
                    "domain": s.domain, "source": s.source, "hits": s.hits, "bytes": s.bytes,
                    "first": s.first, "last": s.last, "paths": list(s.paths)[-5:],
                } for s in domains[:500]],
                "connections": [{
                    "proto": c.proto, "remote_ip": c.remote_ip, "remote_port": c.remote_port,
                    "domain": d.dns_map.get(c.remote_ip), "service": _proto_label(c.proto, c.remote_port),
                    "bytes_up": c.bytes_up, "bytes_down": c.bytes_down, "packets": c.packets,
                    "first": c.first, "last": c.last,
                } for c in conns],
            }

    def events_since(self, since: int, ip: str | None = None, limit: int = 200) -> list[dict]:
        with self.lock:
            evs = [e for e in self.events if e["id"] > since and (ip is None or e["ip"] == ip)]
        return evs[-limit:]

    def status(self) -> dict:
        with self.lock:
            return {
                "uptime": _now() - self.started,
                "devices": len(self.devices),
                "packets": self.packets_total,
                "subnets": [str(n) for n in self.subnets],
            }


_PORTS = {
    20: "FTP-DATA", 21: "FTP", 22: "SSH", 23: "TELNET", 25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP",
    80: "HTTP", 110: "POP3", 123: "NTP", 137: "NETBIOS", 143: "IMAP", 443: "HTTPS", 445: "SMB",
    465: "SMTPS", 587: "SMTP", 853: "DNS-TLS", 993: "IMAPS", 995: "POP3S", 1194: "OPENVPN",
    1723: "PPTP", 3389: "RDP", 3478: "STUN/WEBRTC", 5060: "SIP", 5222: "XMPP", 5228: "GOOGLE-PUSH",
    5353: "MDNS", 8080: "HTTP-ALT", 8443: "HTTPS-ALT", 51820: "WIREGUARD",
}


def _proto_label(proto: str, port: int) -> str:
    name = _PORTS.get(port)
    if proto == "UDP" and port == 443:
        return "QUIC"
    return name or f"{proto}/{port}"


_NOISE_SUFFIXES = (".local", ".arpa", ".lan", ".localdomain", ".internal")


def _is_noise(domain: str) -> bool:
    return "." not in domain or domain.endswith(_NOISE_SUFFIXES)
