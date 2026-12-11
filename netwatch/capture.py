"""Live packet capture (scapy) feeding the Store.

What can be seen from passive capture:
  * bytes up/down per device, remote IPs and ports
  * DNS queries (which domain a device looked up) + the IPs they resolved to
  * TLS SNI (the hostname of every HTTPS connection, even though content is encrypted)
  * plain HTTP Host + path (full URL, only for unencrypted http://)
  * DHCP hostnames and MAC addresses
  * passive device fingerprinting: MAC vendor (OUI), OS/device guesses from
    TCP SYN shape, DHCP options and HTTP User-Agent, mDNS/SSDP services
HTTPS page content and full HTTPS URLs are encrypted and are NOT visible.
"""
from __future__ import annotations

import socket
import struct
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from . import fingerprint as _fp
from .oui import normalize_mac
from .store import Store

HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"PATCH ", b"OPTIONS ")

# --- TZSP (MikroTik packet-sniffer streaming, UDP port 37008) -----------------
# Wire format: Version(1) Type(1) EncapsulatedProtocol(2, big-endian), then
# tagged fields [Tag(1) Length(1) Value(Length)] terminated by TAG_END (0x01,
# no length/value), then the encapsulated frame. MikroTik sends Ethernet
# frames (protocol 0x0001) for /tool sniffer streaming, e.g.
# 01 00 00 01 01 <dst-mac><src-mac><ethertype><IP...>
TZSP_UDP_PORT = 37008
TZSP_TAG_END = 0x01
TZSP_TAG_PADDING = 0x00
TZSP_ENCAP_ETHERNET = 0x0001
TZSP_ENCAP_DOT11 = 0x0012


def parse_tzsp(data: bytes) -> tuple[int, bytes] | None:
    """Split a TZSP datagram into (encapsulated_protocol, frame), or None."""
    if len(data) < 5:
        return None
    proto = struct.unpack("!H", data[2:4])[0]
    i = 4
    while i < len(data):
        tag = data[i]
        i += 1
        if tag == TZSP_TAG_END:
            return proto, data[i:]
        if tag == TZSP_TAG_PADDING:
            continue
        if i >= len(data):
            return None  # length byte missing: truncated/malformed
        i += 1 + data[i]  # skip length byte + value
        if i > len(data):
            return None
    return None  # no END tag: not (complete) TZSP


def parse_sni(payload: bytes) -> str | None:
    """Extract server_name from a TLS ClientHello record, or None."""
    try:
        if len(payload) < 43 or payload[0] != 0x16 or payload[5] != 0x01:
            return None
        pos = 9 + 2 + 32  # record hdr(5) + handshake hdr(4) + version(2) + random(32)
        sid_len = payload[pos]
        pos += 1 + sid_len
        cs_len = struct.unpack("!H", payload[pos:pos + 2])[0]
        pos += 2 + cs_len
        comp_len = payload[pos]
        pos += 1 + comp_len
        ext_total = struct.unpack("!H", payload[pos:pos + 2])[0]
        pos += 2
        end = min(len(payload), pos + ext_total)
        while pos + 4 <= end:
            etype, elen = struct.unpack("!HH", payload[pos:pos + 4])
            pos += 4
            if etype == 0x0000:  # server_name
                # list len(2) type(1) name len(2) name
                name_len = struct.unpack("!H", payload[pos + 3:pos + 5])[0]
                return payload[pos + 5:pos + 5 + name_len].decode("ascii", "ignore") or None
            pos += elen
    except (IndexError, struct.error, UnicodeError):
        return None
    return None


def parse_http(payload: bytes) -> tuple[str, str] | None:
    """Return (host, path) for a plain HTTP request, or None."""
    if not payload.startswith(HTTP_METHODS):
        return None
    try:
        head = payload.split(b"\r\n\r\n", 1)[0].decode("latin-1")
        lines = head.split("\r\n")
        path = lines[0].split(" ")[1]
        host = next((l.split(":", 1)[1].strip() for l in lines[1:] if l.lower().startswith("host:")), None)
        if not host:
            return None
        return host.split(":")[0], path[:300]
    except (IndexError, UnicodeError):
        return None


class Capture:
    def __init__(self, store: Store, iface: str | None = None, bpf: str = "ip"):
        self.store = store
        self.iface = iface
        self.bpf = bpf
        self.sniffer = None
        self._resolver = ThreadPoolExecutor(max_workers=4)
        self._resolved: set[str] = set()
        self._lock = threading.Lock()
        # Diagnostics: lets the UI warn when only this device's traffic is
        # visible (the classic symptom of capturing on a switched network
        # without port mirroring / a TZSP stream from the router).
        self.packets_seen = 0
        self.tzsp_packets = 0
        self.local_ips_seen: set[str] = set()

    def stats(self) -> dict:
        with self._lock:
            return {"packets": self.packets_seen, "tzsp_packets": self.tzsp_packets,
                    "distinct_local": len(self.local_ips_seen),
                    "local_ips": sorted(self.local_ips_seen)}

    def handle_tzsp_datagram(self, data: bytes) -> bool:
        """Feed one TZSP datagram (MikroTik streaming) into the store."""
        parsed = parse_tzsp(data)
        if parsed is None:
            return False
        proto, frame = parsed
        with self._lock:
            self.tzsp_packets += 1
        try:
            from scapy.layers.inet import IP
            from scapy.layers.l2 import Ether

            if proto == TZSP_ENCAP_ETHERNET:
                pkt = Ether(frame)
            elif proto == TZSP_ENCAP_DOT11:
                from scapy.layers.dot11 import Dot11
                pkt = Dot11(frame)
            elif frame and frame[0] >> 4 in (4, 6):
                pkt = IP(frame)  # non-standard router sending raw IP
            else:
                pkt = Ether(frame)
            if IP not in pkt:
                return False
            self._handle(pkt, tzsp=True)
            return True
        except Exception:
            return False

    def start(self) -> None:
        from scapy.all import AsyncSniffer, conf  # imported lazily: needs root/capture rights

        conf.verb = 0
        try:
            self._start_sniffer(AsyncSniffer, self.bpf)
        except Exception as e:
            if "filter" not in str(e).lower():
                raise
            # libpcap missing (Linux): capture without a kernel filter; _handle skips non-IP.
            self._start_sniffer(AsyncSniffer, None)

    def _start_sniffer(self, AsyncSniffer, bpf) -> None:
        self.sniffer = AsyncSniffer(iface=self.iface, filter=bpf, prn=self._handle, store=False)
        self.sniffer.start()
        # Errors (no admin rights, bad interface, no Npcap) happen inside the sniffer thread;
        # wait briefly so they can be reported to the operator instead of failing silently.
        for _ in range(15):
            time.sleep(0.1)
            if self.sniffer.exception is not None:
                raise self.sniffer.exception
            if self.sniffer.thread is not None and not self.sniffer.thread.is_alive():
                raise OSError("capture stopped immediately (check interface and privileges)")

    def stop(self) -> None:
        if self.sniffer and self.sniffer.running:
            try:
                self.sniffer.stop(join=False)
            except Exception:
                pass

    # -------------------------------------------------------------------
    def _reverse_dns(self, ip: str) -> None:
        with self._lock:
            if ip in self._resolved:
                return
            self._resolved.add(ip)

        def job():
            try:
                name = socket.gethostbyaddr(ip)[0]
                self.store.set_hostname(ip, name)
            except OSError:
                pass

        self._resolver.submit(job)

    @staticmethod
    def _dns_items(section):
        """Yield DNS question/RR items from a possibly chained section."""
        cur = section
        while cur is not None and (hasattr(cur, "qname") or hasattr(cur, "rrname")):
            yield cur
            cur = getattr(cur, "payload", None)

    @staticmethod
    def _dns_text(v) -> str:
        if isinstance(v, (bytes, bytearray)):
            return bytes(v).decode(errors="ignore")
        return str(v or "")

    def _observe_discovery(self, pkt, ip, smac) -> None:
        """Passive DHCP/mDNS/SSDP observations, including broadcast packets
        that the normal local-subnet traffic filter would otherwise skip."""
        from scapy.layers.dhcp import BOOTP, DHCP
        from scapy.layers.dns import DNS
        from scapy.layers.inet import UDP
        from scapy.packet import Raw

        if UDP not in pkt:
            return
        sport, dport = pkt[UDP].sport, pkt[UDP].dport
        ports = {sport, dport}

        if DHCP in pkt and ports & {67, 68}:
            opts = {}
            for o in pkt[DHCP].options:
                if isinstance(o, tuple) and len(o) >= 2:
                    opts[str(o[0]).lower()] = o[1]
            hostname = self._dns_text(opts.get("hostname")).strip() or None
            mac = normalize_mac(pkt[BOOTP].chaddr) if BOOTP in pkt else None
            device_ip = next(
                (str(x) for x in (opts.get("requested_addr"),
                                  pkt[BOOTP].ciaddr if BOOTP in pkt else None,
                                  ip.src)
                 if x and self.store.is_local(str(x))), None)
            if device_ip:
                cls = _fp.classify_dhcp(opts)
                self.store.set_device_info(
                    device_ip, mac=mac or smac, hostname=hostname, source="dhcp",
                    os_guess=cls.get("os_guess"),
                    os_confidence=cls.get("os_confidence", 0),
                    device_type=cls.get("device_type"),
                    dhcp_vendor_class=cls.get("dhcp_vendor_class"),
                    dhcp_params=cls.get("dhcp_params"),
                    dhcp_fingerprint=cls.get("dhcp_fingerprint"),
                    evidence=cls.get("dhcp_fingerprint"))
            return

        if ports & {5353} and DNS in pkt:
            self._observe_mdns(pkt, ip, smac)
            return

        if ports & {1900} and Raw in pkt:
            if not self.store.is_local(ip.src):
                return
            info = _fp.parse_ssdp(bytes(pkt[Raw].load))
            if info:
                svc = info.get("service")
                label = _fp.service_label(svc or "")
                dtype = _fp.infer_device_type(None, None, [svc, label] if svc else [])
                self.store.set_device_info(
                    ip.src, mac=smac, source="ssdp",
                    http_server=info.get("server"), ssdp_server=info.get("server"),
                    service=svc, services=[label] if label else [],
                    device_type=dtype, evidence=info.get("location"))
            return

    def _observe_mdns(self, pkt, ip, smac) -> None:
        from scapy.layers.dns import DNS

        dns = pkt[DNS]
        services: list[str] = []
        names: list[str] = []
        model = None
        addr_map: dict[str, str] = {}
        items = []
        for section in (dns.qd, dns.an, dns.ns, dns.ar):
            try:
                items.extend(self._dns_items(section))
            except Exception:
                pass
        for rr in items:
            rrname = self._dns_text(getattr(rr, "rrname", b"")).strip(".").lower()
            qname = self._dns_text(getattr(rr, "qname", b"")).strip(".").lower()
            name = rrname or qname
            rtype = getattr(rr, "type", getattr(rr, "qtype", None))
            rdata = getattr(rr, "rdata", None)
            if name.startswith("_") and name not in services:
                services.append(name)
            if rtype == 1 and name and rdata:  # A
                addr_map[name] = str(rdata)
            elif rtype == 12 and rdata:  # PTR target host
                target = self._dns_text(rdata).strip(".")
                if target and target not in names:
                    names.append(target)
            elif rtype == 16:  # TXT
                values = rdata if isinstance(rdata, (list, tuple)) else [rdata]
                for v in values or []:
                    text = self._dns_text(v)
                    if "=" in text:
                        k, _, val = text.partition("=")
                        if k.strip().lower() in ("model", "ty") and val.strip():
                            model = model or val.strip()[:120]

        labels = [lbl for lbl in (_fp.service_label(s) for s in services) if lbl]
        dtype = _fp.infer_device_type(None, None, services + labels, model)
        handled: set[str] = set()
        for host_name, addr in addr_map.items():
            if not self.store.is_local(addr):
                continue
            handled.add(addr)
            self.store.set_device_info(
                addr, mac=smac if addr == ip.src else None, source="mdns",
                hostname=host_name.split(".")[0] or None,
                mdns_name=host_name, services=services + labels,
                device_model=model, device_type=dtype, evidence=host_name)
        if self.store.is_local(ip.src) and ip.src not in handled:
            self.store.set_device_info(
                ip.src, mac=smac, source="mdns",
                mdns_names=names, services=services + labels,
                device_model=model, device_type=dtype,
                evidence=names[0] if names else (services[0] if services else None))

    def _handle(self, pkt, tzsp: bool = False) -> None:
        from scapy.layers.dhcp import DHCP
        from scapy.layers.dns import DNS, DNSRR
        from scapy.layers.inet import IP, TCP, UDP  # Raw lives in scapy.packet, not .inet
        from scapy.layers.l2 import Ether

        # TZSP decapsulation (MikroTik packet sniffer streaming to this PC)
        if UDP in pkt and (pkt[UDP].dport == TZSP_UDP_PORT or pkt[UDP].sport == TZSP_UDP_PORT):
            self.handle_tzsp_datagram(bytes(pkt[UDP].payload))
            return
        if IP not in pkt:
            return
        ip = pkt[IP]
        src, dst, length = ip.src, ip.dst, int(ip.len or len(ip))
        src_local, dst_local = self.store.is_local(src), self.store.is_local(dst)
        smac = pkt[Ether].src if Ether in pkt else None
        dmac = pkt[Ether].dst if Ether in pkt else None
        # MikroTik sends all-zero MACs when sniffing interfaces without L2 info.
        if smac == "00:00:00:00:00:00":
            smac = None
        if dmac == "00:00:00:00:00:00":
            dmac = None
        # Passive fingerprinting first: DHCP/mDNS/SSDP broadcasts must be
        # observed even when neither endpoint is a local unicast address.
        try:
            self._observe_discovery(pkt, ip, smac)
        except Exception:
            pass
        if not tzsp and not (src_local or dst_local):
            return
        with self._lock:
            self.packets_seen += 1
            if src_local:
                self.local_ips_seen.add(src)
            if dst_local:
                self.local_ips_seen.add(dst)

        proto, sport, dport, payload = "IP", 0, 0, b""
        if TCP in pkt:
            proto, sport, dport = "TCP", pkt[TCP].sport, pkt[TCP].dport
            payload = bytes(pkt[TCP].payload)
        elif UDP in pkt:
            proto, sport, dport = "UDP", pkt[UDP].sport, pkt[UDP].dport
            payload = bytes(pkt[UDP].payload)

        # smac/dmac extracted above (before the local-subnet filter)

        if src_local:
            # When capturing on the gateway, src MAC of outbound packets is the device itself.
            self.store.add_traffic(src, "up", length, dst, dport, proto, smac)
            self._reverse_dns(src)
        if dst_local:
            self.store.add_traffic(dst, "down", length, src, sport, proto, dmac)
            self._reverse_dns(dst)

        # ---- TCP SYN OS fingerprint (outbound SYNs from local devices) ---
        if src_local and TCP in pkt:
            try:
                flags = int(pkt[TCP].flags)
                if flags & 0x02 and not flags & 0x10:  # SYN set, ACK clear
                    cls = _fp.classify_tcp_syn(ip.ttl, pkt[TCP].window, pkt[TCP].options)
                    self.store.set_device_info(
                        src, mac=smac, source="tcp-fingerprint",
                        os_guess=cls.get("os_guess"),
                        os_confidence=cls.get("os_confidence", 0),
                        device_type=cls.get("device_type"),
                        tcp_fingerprint=cls.get("tcp_fingerprint"),
                        evidence=cls.get("tcp_fingerprint"))
            except Exception:
                pass

        # ---- DNS -------------------------------------------------------
        if DNS in pkt and (sport == 53 or dport == 53):
            dns = pkt[DNS]
            try:
                if dns.qr == 0 and src_local and dns.qd is not None:
                    q = dns.qd.qname.decode(errors="ignore")
                    self.store.add_domain(src, q, "dns")
                elif dns.qr == 1 and dst_local and dns.an is not None:
                    qname = dns.qd.qname.decode(errors="ignore") if dns.qd is not None else None
                    for i in range(dns.ancount or 0):
                        rr = dns.an[i] if not isinstance(dns.an, list) else dns.an[i]
                        if isinstance(rr, DNSRR) and rr.type in (1, 28) and qname:
                            self.store.map_dns(dst, str(rr.rdata), qname)
            except (AttributeError, IndexError, TypeError):
                pass
            return

        # ---- DHCP hostname ---------------------------------------------
        if DHCP in pkt:
            for opt in pkt[DHCP].options:
                if isinstance(opt, tuple) and opt[0] == "hostname":
                    name = opt[1].decode(errors="ignore") if isinstance(opt[1], bytes) else str(opt[1])
                    req_ip = next((o[1] for o in pkt[DHCP].options
                                   if isinstance(o, tuple) and o[0] == "requested_addr"), None)
                    if req_ip and self.store.is_local(req_ip):
                        self.store.set_hostname(req_ip, name)
            return

        if not payload or not src_local:
            return
        # ---- TLS SNI + ClientHello fingerprint ---------------------------
        if proto == "TCP" and payload[:1] == b"\x16":
            tlsfp = _fp.parse_tls_fingerprint(payload)
            if tlsfp:
                try:
                    self.store.set_device_info(src, mac=smac, source="tls-fingerprint",
                                               tls_fingerprint=tlsfp, evidence=tlsfp)
                except Exception:
                    pass
            sni = parse_sni(payload)
            if sni:
                self.store.add_domain(src, sni, "sni", remote_ip=dst)
                return
        # ---- plain HTTP --------------------------------------------------
        if proto == "TCP":
            headers = _fp.parse_http_headers(payload)
            ua = headers.get("user_agent")
            server = headers.get("server")
            if ua or server:
                try:
                    cls = _fp.classify_user_agent(ua or "")
                    dtype = cls.get("device_type") or _fp.infer_device_type(
                        None, cls.get("os_guess"), [], cls.get("device_model"))
                    self.store.set_device_info(
                        src, mac=smac,
                        source="user-agent" if ua else "http-server",
                        user_agent=ua, http_server=server,
                        os_guess=cls.get("os_guess"),
                        os_confidence=cls.get("os_confidence", 0),
                        device_type=dtype, device_model=cls.get("device_model"),
                        evidence=ua or server)
                except Exception:
                    pass
            http = parse_http(payload)
            if http:
                self.store.add_domain(src, http[0], "http", path=http[1], remote_ip=dst)


class TzspReceiver:
    """Plain UDP listener for a MikroTik TZSP stream (no Npcap/Admin needed).

    The router does the sniffing at the gateway, where it sees every device;
    this socket only receives the forwarded frames on UDP 37008.
    """

    def __init__(self, capture: Capture, host: str = "0.0.0.0", port: int = TZSP_UDP_PORT):
        self.capture = capture
        self.host = host
        self.port = port
        self.sock: socket.socket | None = None
        self.thread: threading.Thread | None = None
        self._stop = threading.Event()
        self.packets = 0
        self.last_seen: float | None = None

    def start(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((self.host, self.port))
        except OSError as e:
            sock.close()
            raise OSError(
                f"Cannot listen on UDP {self.host}:{self.port} ({e}). "
                "Port 37008 may already be in use by another NETWATCH instance.") from e
        sock.settimeout(0.5)
        self.sock = sock
        self.port = sock.getsockname()[1]  # resolves port=0 (tests/ephemeral)
        self._stop.clear()
        self.thread = threading.Thread(target=self._loop, daemon=True, name="tzsp-receiver")
        self.thread.start()

    def _loop(self) -> None:
        while not self._stop.is_set() and self.sock is not None:
            try:
                data, _addr = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            self.packets += 1
            self.last_seen = time.time()
            self.capture.handle_tzsp_datagram(data)

    def stop(self) -> None:
        self._stop.set()
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None
        if self.thread is not None:
            self.thread.join(timeout=2)
            self.thread = None

    def stats(self) -> dict:
        return {"tzsp_packets": self.packets, "tzsp_port": self.port,
                "tzsp_last_seen": self.last_seen}


class TzspSource:
    """Engine source for ROUTER/TZSP mode: Capture fed only by the UDP stream."""

    def __init__(self, store: Store, host: str = "0.0.0.0", port: int = TZSP_UDP_PORT):
        self.capture = Capture(store)
        self.receiver = TzspReceiver(self.capture, host, port)

    def start(self) -> None:
        self.receiver.start()

    def stop(self) -> None:
        self.receiver.stop()

    def stats(self) -> dict:
        return {**self.capture.stats(), **self.receiver.stats()}
