"""Passive device fingerprinting (no probing of the devices themselves).

Classifiers here only turn data already present in observed traffic into
hints: TCP SYN shape (TTL/window/options), DHCP options, HTTP headers,
SSDP announcements, and TLS ClientHello shape. Confidence is a rough
0-100 score; stronger evidence (DHCP/UA) overrides weaker (TCP TTL).
Nothing here can (or should) claim CPU/RAM/storage specs — those are not
visible on the wire.
"""
from __future__ import annotations

import hashlib
import re
import struct

# --------------------------------------------------------------------------
# TCP SYN fingerprint
# --------------------------------------------------------------------------

def initial_ttl(observed: int | None) -> int | None:
    """Infer the sender's initial TTL (standard values 32/64/128/255)."""
    if not observed or observed <= 0:
        return None
    for cand in (32, 64, 128, 255):
        if observed <= cand:
            return cand
    return None


def _opt_names(options) -> list[str]:
    names = []
    for opt in options or []:
        if isinstance(opt, tuple) and opt:
            name = str(opt[0]).upper()
        elif isinstance(opt, str):
            name = opt.upper()
        else:
            continue
        names.append({"WSCALE": "WS", "SACKOK": "SAK", "TIMESTAMP": "TS",
                      "SAK": "SAK"}.get(name, name))
    return names


def classify_tcp_syn(ttl, window, options) -> dict:
    """Classify a TCP SYN by TTL + window + option order (p0f-style heuristics)."""
    init = initial_ttl(ttl)
    names = _opt_names(options)
    order = "-".join(names)
    evidence = f"TTL {ttl} (init {init}) win {window} opts {order or '-'}"
    result = {"os_guess": None, "os_confidence": 0, "device_type": None,
              "tcp_fingerprint": evidence}
    if init == 128:
        # TTL 128 is overwhelmingly Windows on a LAN (a few hops away).
        conf = 72
        if window in (64240, 65535, 8192, 65535) or (window and window >= 32768):
            conf += 8
        if "MSS" in names:
            conf += 5
        result.update(os_guess="Windows", os_confidence=min(conf, 88),
                      device_type="Komputer")
    elif init == 255:
        result.update(os_guess="Embedded / Network Device", os_confidence=62,
                      device_type="Perangkat jaringan/embedded",
                      evidence=evidence)
    elif init == 64:
        if names[:3] == ["MSS", "NOP", "WS"] or names[:2] == ["MSS", "NOP"]:
            # BSD-derived stack order (macOS/iOS and some appliances)
            result.update(os_guess="macOS / iOS (BSD TCP/IP)", os_confidence=66,
                          device_type="Komputer/Apple")
        elif names[:2] == ["MSS", "SAK"] or names[:3] == ["MSS", "SAK", "TS"]:
            result.update(os_guess="Linux / Android", os_confidence=72,
                          device_type="Komputer/Android")
        elif "TS" in names and "WS" in names:
            result.update(os_guess="Linux / BSD (umum)", os_confidence=52)
        else:
            result.update(os_guess="Linux/Unix-like (TTL 64)", os_confidence=42)
        if window and 0 < window < 4096:
            result.update(os_guess="Embedded / IoT (Linux)", os_confidence=58,
                          device_type="IoT/Embedded")
    elif init == 32:
        result.update(os_guess="Embedded / Network Device", os_confidence=55,
                      device_type="Perangkat jaringan/embedded")
    return result


# --------------------------------------------------------------------------
# DHCP fingerprint
# --------------------------------------------------------------------------

def _as_text(v) -> str:
    if isinstance(v, (bytes, bytearray)):
        return bytes(v).decode("utf-8", "ignore").strip()
    return str(v or "").strip()


def classify_dhcp(opts: dict) -> dict:
    """opts: normalized DHCP options (hostname, param_req_list, vendor_class_id...)."""
    hostname = _as_text(opts.get("hostname"))
    vendor_class = _as_text(opts.get("vendor_class_id"))
    params = [int(p) for p in (opts.get("param_req_list") or []) if str(p).isdigit()]
    vc = vendor_class.lower()
    hn = hostname.lower()
    out = {"os_guess": None, "os_confidence": 0, "device_type": None,
           "dhcp_vendor_class": vendor_class or None,
           "dhcp_params": params or None,
           "dhcp_fingerprint": None}
    evidence_bits = []
    if vendor_class:
        evidence_bits.append(f"vendor-class={vendor_class}")
    if params:
        evidence_bits.append("params=" + ",".join(map(str, params)))
    out["dhcp_fingerprint"] = " ".join(evidence_bits) or None

    if vc.startswith("msft") or "microsoft" in vc or (249 in params and 252 in params) \
            or hn.startswith(("desktop-", "laptop-", "win-")):
        out.update(os_guess="Windows", os_confidence=86, device_type="Komputer")
    elif "android" in vc or hn.startswith("android") or "dhcpcd" in vc and hn.startswith("android"):
        out.update(os_guess="Android", os_confidence=86,
                   device_type="Tablet Android" if "tab" in hn else "Smartphone Android")
    elif "iphone" in hn or "ipad" in hn:
        out.update(os_guess="Apple iOS", os_confidence=92,
                   device_type="iPad" if "ipad" in hn else "iPhone")
    elif "macbook" in hn or "imac" in hn or "macmini" in hn or "apple" in vc:
        out.update(os_guess="macOS", os_confidence=82, device_type="Komputer Apple")
    elif 119 in params and 252 in params and params[:2] == [1, 3]:
        out.update(os_guess="Apple iOS / macOS", os_confidence=62)
    elif "dhcpcd" in vc or "udhcpc" in vc:
        out.update(os_guess="Linux / Android (dhcpcd)", os_confidence=55)
    return out


# --------------------------------------------------------------------------
# HTTP headers / User-Agent
# --------------------------------------------------------------------------

def parse_http_headers(payload: bytes) -> dict:
    """First-occurrence User-Agent / Server headers from an HTTP request or response."""
    if not payload:
        return {}
    try:
        head = payload.split(b"\r\n\r\n", 1)[0].decode("latin-1")
    except Exception:
        return {}
    out = {}
    for line in head.split("\r\n")[1:]:
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip().lower()
        if key in ("user-agent", "server") and key not in out:
            out[key.replace("-", "_")] = value.strip()[:300]
    return out


def classify_user_agent(ua: str) -> dict:
    ua = (ua or "").strip()
    low = ua.lower()
    out = {"os_guess": None, "os_confidence": 0, "device_type": None,
           "device_model": None, "browser": None}
    if not ua:
        return out
    if "iphone" in low:
        out.update(os_guess="Apple iOS", os_confidence=94, device_type="iPhone",
                   device_model="iPhone")
    elif "ipad" in low:
        out.update(os_guess="Apple iOS", os_confidence=94, device_type="iPad",
                   device_model="iPad")
    elif "android" in low:
        mobile = "mobile" in low
        out.update(os_guess="Android", os_confidence=94,
                   device_type="Smartphone Android" if mobile else "Tablet Android")
    elif "windows nt" in low:
        out.update(os_guess="Windows", os_confidence=94, device_type="Komputer")
    elif "macintosh" in low or "mac os x" in low:
        out.update(os_guess="macOS", os_confidence=92, device_type="Komputer Apple")
    elif "cros" in low:
        out.update(os_guess="ChromeOS", os_confidence=85, device_type="Komputer")
    elif "crkey" in low or "chromecast" in low:
        out.update(os_guess="Chromecast OS", os_confidence=85,
                   device_type="Streaming/TV")
    elif "playstation" in low:
        out.update(os_guess="PlayStation OS", os_confidence=88, device_type="Konsol game")
    elif "xbox" in low:
        out.update(os_guess="Xbox OS", os_confidence=88, device_type="Konsol game")
    elif any(x in low for x in ("smarttv", "smart-tv", "bravia", "viera", "webos", "tizen")):
        out.update(os_guess="Smart TV OS", os_confidence=80, device_type="Smart TV")
    elif "linux" in low:
        out.update(os_guess="Linux", os_confidence=80, device_type="Komputer")
    elif any(x in low for x in ("curl/", "wget/", "python-requests", "go-http-client", "okhttp")):
        out.update(os_guess="Script/Tool HTTP client", os_confidence=80,
                   device_type="Aplikasi/Tool")
    # browser hint (best effort, lowest priority)
    for name, token in (("Chrome", "chrome/"), ("Firefox", "firefox/"),
                        ("Safari", "safari/"), ("Edge", "edg/")):
        if token in low:
            out["browser"] = name
            break
    return out


# --------------------------------------------------------------------------
# SSDP / mDNS service hints
# --------------------------------------------------------------------------

def parse_ssdp(payload: bytes) -> dict:
    """Parse an SSDP NOTIFY/M-SEARCH/response header block."""
    if not payload or not (payload.startswith((b"NOTIFY ", b"M-SEARCH", b"HTTP/1"))):
        return {}
    headers = {}
    for line in payload.decode("latin-1", "ignore").split("\r\n")[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    service = headers.get("st") or headers.get("nt") or ""
    return {"server": headers.get("server", "")[:200] or None,
            "service": service[:120] or None,
            "location": headers.get("location", "")[:300] or None}


_SERVICE_TYPES = {
    "_ipp._tcp": "Printer (IPP)", "_printer._tcp": "Printer", "_pdl-datastream._tcp": "Printer",
    "_http._tcp": "Web server", "_https._tcp": "Web server (TLS)",
    "_airplay._tcp": "AirPlay", "_googlecast._tcp": "Chromecast",
    "_homekit._tcp": "HomeKit", "_smb._tcp": "SMB/Windows share",
    "_ssh._tcp": "SSH", "_raop._tcp": "AirPlay audio",
    "_scanner._tcp": "Scanner", "_companion-link._tcp": "Apple companion",
    "_sleep-proxy._tcp": "Sleep proxy", "_datadiscovery._tcp": "Data discovery",
}


def service_label(name: str) -> str | None:
    """Human label for an mDNS/SSDP service name or token, if recognizable."""
    n = (name or "").lower()
    for token, label in _SERVICE_TYPES.items():
        if token in n:
            return label
    if "device:mediarenderer" in n or "mediarenderer" in n:
        return "Media renderer (UPnP)"
    if "dial" in n:
        return "DIAL (casting)"
    if "contentdirectory" in n:
        return "Media server (UPnP)"
    return None


def infer_device_type(vendor: str | None, os_guess: str | None,
                      services=(), model: str | None = None,
                      mdns_names=()) -> str | None:
    """Best-effort device class from vendor + OS + advertised services."""
    v = (vendor or "").lower()
    osl = (os_guess or "").lower()
    svc_text = " ".join(list(services) + list(mdns_names)).lower()
    if any(x in v for x in ("hikvision", "dahua", "axis", "reolink", "annke")) \
            or "camera" in svc_text:
        return "Kamera IP/CCTV"
    if any(x in v for x in ("canon", "epson", "brother", "lexmark")) \
            or service_label(svc_text) == "Printer (IPP)" or "printer" in svc_text:
        return "Printer"
    if "android" in osl:
        return "Smartphone Android"
    if "ios" in osl:
        return "iPhone/iPad"
    if any(x in v for x in ("sonos",)) or "airplay" in svc_text:
        return "Media/AirPlay"
    if "googlecast" in svc_text or service_label(svc_text) == "Chromecast":
        return "Chromecast/TV"
    if any(x in v for x in ("mikrotik", "ubiquiti", "ruijie", "aruba", "cisco")) \
            or "embedded" in osl or "network device" in osl:
        return "Perangkat jaringan"
    if model and any(k in model.lower() for k in ("playstation", "xbox")):
        return "Konsol game"
    return None


# --------------------------------------------------------------------------
# TLS ClientHello fingerprint (JA3)
# --------------------------------------------------------------------------

def _is_grease(v: int) -> bool:
    return (v & 0x0f0f) == 0x0a0a and (v >> 8) == (v & 0xff)


def parse_tls_fingerprint(payload: bytes) -> str | None:
    """JA3-style fingerprint of a TLS ClientHello record, or None."""
    try:
        if len(payload) < 43 or payload[0] != 0x16 or payload[5] != 0x01:
            return None
        version = struct.unpack("!H", payload[9:11])[0]
        pos = 9 + 2 + 32
        sid_len = payload[pos]
        pos += 1 + sid_len
        cs_len = struct.unpack("!H", payload[pos:pos + 2])[0]
        pos += 2
        ciphers = [struct.unpack("!H", payload[i:i + 2])[0]
                   for i in range(pos, min(pos + cs_len, len(payload) - 1), 2)]
        pos += cs_len
        comp_len = payload[pos]
        pos += 1 + comp_len
        extensions, groups, formats = [], [], []
        if pos + 2 <= len(payload):
            ext_total = struct.unpack("!H", payload[pos:pos + 2])[0]
            pos += 2
            end = min(len(payload), pos + ext_total)
            while pos + 4 <= end:
                etype, elen = struct.unpack("!HH", payload[pos:pos + 4])
                pos += 4
                value = payload[pos:pos + elen]
                ext_val = payload[pos:pos + elen]
                if etype == 10 and len(value) >= 2:  # supported_groups
                    glen = struct.unpack("!H", value[:2])[0]
                    groups = [struct.unpack("!H", value[i:i + 2])[0]
                              for i in range(2, min(2 + glen, len(value) - 1), 2)]
                elif etype == 11 and value:  # ec_point_formats
                    count = value[0]
                    formats = list(value[1:1 + count])
                extensions.append(etype)
                pos += elen
        def clean(vals):
            return "-".join(str(v) for v in vals if not _is_grease(v))
        ja3 = f"{version},{clean(ciphers)},{clean(extensions)},{clean(groups)},{'-'.join(map(str, formats))}"
        return f"JA3:{hashlib.md5(ja3.encode()).hexdigest()}"
    except Exception:
        return None
