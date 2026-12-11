"""MAC vendor (OUI) lookup from the IEEE registry.

The full registry is bundled as compact text next to this module
(one `001122<TAB>Vendor` per line, generated from the IEEE OUI file).
If the data file is missing, a small built-in fallback table of common
vendors is used so lookup still works for the most common devices.
Randomized (locally administered) MACs used by phones for Wi-Fi privacy
have no vendor and are reported as such instead of a bogus lookup.
"""
from __future__ import annotations

import re
import threading
from pathlib import Path

_DATA_FILE = Path(__file__).with_name("oui.txt")
_lock = threading.Lock()
_table: dict[str, str] | None = None

_IEEE_RE = re.compile(r"^([0-9A-Fa-f]{6})\s+\(base 16\)\s+(.*\S)\s*$")

# Fallback for when oui.txt is unavailable (e.g. a source checkout without
# the generated data file): common office/network vendors by OUI prefix.
_FALLBACK = {
    "000C29": "VMware", "005056": "VMware", "080027": "Oracle VirtualBox",
    "0C8BFD": "Apple", "001C4C": "Apple", "3C0754": "Apple", "ACDE48": "Apple",
    "28CFC1": "Apple", "A4C3F0": "Apple", "E0B9E5": "Apple", "F0B4F7": "Apple",
    "D08C9C": "Samsung Electronics", "A8E9B9": "Samsung Electronics",
    "5C0A5B": "Samsung Electronics", "E8B4D8": "Samsung Electronics",
    "F0189E": "Samsung Electronics", "100A87": "Samsung Electronics",
    "D427A5": "Samsung", "B87F4F": "Samsung", "34CE00": "Samsung",
    "0013FD": "Fujitsu", "001B5E": "Dell", "D0DE9D": "Dell", "B0E1E5": "Dell",
    "4CBB55": "Dell", "F12D9A": "HP", "001B72": "HP", "B43A9F": "HP",
    "3C7C3F": "Lenovo", "DC1A06": "Lenovo", "28B461": "Lenovo",
    "801F02": "Intel", "0013CE": "Intel", "3C8FEF": "Intel", "AC1F6B": "Intel",
    "D48A97": "Xiaomi", "7823AE": "Xiaomi", "64B4F0": "Xiaomi", "E8C86A": "Xiaomi",
    "18B430": "Xiaomi", "2418F8": "Xiaomi", "50C7BF": "TP-Link", "14CC20": "TP-Link",
    "C0DA09": "TP-Link", "5CA0C8": "TP-Link", "50FBCA": "Huawei", "001E10": "Huawei",
    "ECCCC9": "Huawei", "001122": "MikroTik", "DC2F77": "MikroTik", "4CCC6B": "MikroTik",
    "6C3B6E": "MikroTik", "D0EAA1": "MikroTik", "4C5E0C": "MikroTik",
    "001545": "Cisco", "C8D3FF": "Cisco", "F4CFE2": "Cisco", "8029E7": "Ubiquiti",
    "F09FC2": "Ubiquiti", "0431E5": "Ubiquiti", "002431": "Asus", "0426AA": "Asus",
    "E07A5F": "Asus", "103C83": "Realtek", "525400": "Realtek",
    "001E8C": "Hikvision", "BC09D9": "Hikvision", "4C2D9B": "Hikvision",
    "243C35": "Dahua", "A02483": "Dahua", "001122": "MikroTik",
    "1C7EE3": "Canon", "A4F4C6": "Canon", "D83A72": "Canon",
    "001D0E": "Epson", "A44C40": "Epson", "BEBEFF": "Broadcast (invalid example)",
    "3C5A37": "Google", "9465E6": "Google", "F4F5D8": "Google", "54F2F0": "Google",
    "001E0C": "Sony", "F48E38": "Sony", "74E1C2": "Sony",
    "001BD4": "LG Electronics", "E8E0EC": "LG Electronics", "788F80": "LG Electronics",
    "00284B": "Sonos", "B8E937": "Sonos", "782150": "Sonos",
    "001D4F": "Microsoft", "7C1E52": "Microsoft", "5C8C19": "Microsoft",
}


def _load() -> dict[str, str]:
    global _table
    if _table is not None:
        return _table
    with _lock:
        if _table is not None:
            return _table
        table: dict[str, str] = {}
        try:
            for line in _DATA_FILE.read_text(encoding="utf-8", errors="ignore").splitlines():
                if not line or line.startswith("#"):
                    continue
                if "\t" in line:  # compact bundled format: PREFIX<TAB>Vendor
                    prefix, _, vendor = line.partition("\t")
                    prefix = prefix.strip().upper().replace(":", "").replace("-", "")
                    if len(prefix) == 6 and vendor.strip():
                        table[prefix] = vendor.strip()
                    continue
                m = _IEEE_RE.match(line)
                if m:
                    table[m.group(1).upper()] = m.group(2).strip()
        except OSError:
            pass
        if not table:  # data file missing/empty: degraded curated fallback
            table = dict(_FALLBACK)
        _table = table
        return _table


def normalize_mac(mac) -> str | None:
    """Normalize any common MAC representation to lowercase 'aa:bb:cc:dd:ee:ff'."""
    if mac is None:
        return None
    if isinstance(mac, (bytes, bytearray)):
        raw = bytes(mac[:6])
        if len(raw) < 6 or raw == b"\x00" * 6:
            return None
        return ":".join(f"{b:02x}" for b in raw)
    s = str(mac).strip().lower()
    if not s or s == "00:00:00:00:00:00":
        return None
    hexpart = re.sub(r"[^0-9a-f]", "", s)
    if len(hexpart) != 12:
        return None
    return ":".join(hexpart[i:i + 2] for i in range(0, 12, 2))


def is_randomized_mac(mac) -> bool:
    """True if the locally-administered bit is set (privacy-randomized MAC)."""
    norm = normalize_mac(mac)
    if not norm:
        return False
    return bool(int(norm[:2], 16) & 0x02)


def vendor_for_mac(mac) -> str | None:
    norm = normalize_mac(mac)
    if not norm:
        return None
    if is_randomized_mac(norm):
        return "Private (randomized MAC)"
    prefix = norm.replace(":", "")[:6].upper()
    return _load().get(prefix)
