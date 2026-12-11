"""Tests for passive device intelligence: OUI vendor, OS fingerprinting
(TCP/DHCP/HTTP/mDNS/SSDP), Store merging, and SQLite persistence."""
import os
import struct
import tempfile
import unittest

from netwatch import fingerprint as fp
from netwatch.capture import Capture
from netwatch.history import HistoryDB
from netwatch.oui import is_randomized_mac, normalize_mac, vendor_for_mac
from netwatch.store import Store

APPLE_MAC = "3c:07:54:11:22:33"  # fallback-table prefix


def _ether():
    from scapy.all import Ether
    return Ether(src=APPLE_MAC, dst="d0:ea:11:f1:85:50")


class TestOui(unittest.TestCase):
    def test_vendor_lookup(self):
        self.assertTrue(vendor_for_mac(APPLE_MAC).startswith("Apple"))
        self.assertEqual(vendor_for_mac("D0:EA:11:F1:85:50"), "Routerboard.com")

    def test_randomized_mac_has_no_vendor(self):
        # 0xaa has the locally-administered bit set (phone Wi-Fi privacy MACs)
        self.assertTrue(is_randomized_mac("aa:bb:cc:dd:ee:ff"))
        self.assertEqual(vendor_for_mac("aa:bb:cc:dd:ee:ff"), "Private (randomized MAC)")

    def test_normalize_forms(self):
        self.assertEqual(normalize_mac("AA-BB-CC-DD-EE-FF"), "aa:bb:cc:dd:ee:ff")
        self.assertEqual(normalize_mac(b"\xaa\xbb\xcc\xdd\xee\xff" + b"\x00" * 10),
                         "aa:bb:cc:dd:ee:ff")
        self.assertIsNone(normalize_mac("00:00:00:00:00:00"))
        self.assertIsNone(normalize_mac("not-a-mac"))


class TestClassifiers(unittest.TestCase):
    def test_tcp_windows_by_ttl128(self):
        r = fp.classify_tcp_syn(117, 64240, [("MSS", 1460), ("NOP", None), ("WScale", 7),
                                             ("NOP", None), ("NOP", None), ("SAckOK", b"")])
        self.assertEqual(r["os_guess"], "Windows")
        self.assertGreaterEqual(r["os_confidence"], 70)

    def test_tcp_linux_order(self):
        r = fp.classify_tcp_syn(61, 64240, [("MSS", 1460), ("SAckOK", b""),
                                            ("Timestamp", (1, 0)), ("NOP", None), ("WScale", 7)])
        self.assertEqual(r["os_guess"], "Linux / Android")

    def test_tcp_bsd_order(self):
        r = fp.classify_tcp_syn(62, 65535, [("MSS", 1460), ("NOP", None), ("WScale", 6),
                                            ("NOP", None), ("NOP", None), ("Timestamp", (1, 0)),
                                            ("SAckOK", b"")])
        self.assertEqual(r["os_guess"], "macOS / iOS (BSD TCP/IP)")

    def test_tcp_embedded_by_ttl255(self):
        r = fp.classify_tcp_syn(250, 4096, [("MSS", 1380)])
        self.assertEqual(r["device_type"], "Perangkat jaringan/embedded")

    def test_dhcp_windows_and_android(self):
        win = fp.classify_dhcp({"hostname": "DESKTOP-TEST1", "vendor_class_id": "MSFT 5.0",
                                "param_req_list": [1, 3, 6, 15, 249, 252]})
        self.assertEqual((win["os_guess"], win["device_type"]), ("Windows", "Komputer"))
        android = fp.classify_dhcp({"hostname": "android-abc123", "vendor_class_id": "dhcpcd-2.0",
                                    "param_req_list": [1, 3, 6, 15, 26, 28, 51, 54]})
        self.assertEqual(android["os_guess"], "Android")
        self.assertIn("Smartphone", android["device_type"])

    def test_user_agent_classification(self):
        phone = ("Mozilla/5.0 (Linux; Android 13; Pixel 7) AppleWebKit/537.36 "
                 "(KHTML, like Gecko) Chrome/120 Mobile Safari/537.36")
        r = fp.classify_user_agent(phone)
        self.assertEqual(r["os_guess"], "Android")
        self.assertEqual(r["device_type"], "Smartphone Android")
        win = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120 Safari/537.36"
        self.assertEqual(fp.classify_user_agent(win)["os_guess"], "Windows")
        iphone = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148"
        r3 = fp.classify_user_agent(iphone)
        self.assertEqual((r3["os_guess"], r3["device_type"]), ("Apple iOS", "iPhone"))

    def test_ssdp_parse(self):
        payload = (b"NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
                   b"NT: urn:schemas-upnp-org:device:MediaRenderer:1\r\n"
                   b"SERVER: Linux/3.14 UPnP/1.0 DemoDLNA/1.0\r\n\r\n")
        info = fp.parse_ssdp(payload)
        self.assertEqual(info["service"], "urn:schemas-upnp-org:device:MediaRenderer:1")
        self.assertIn("DemoDLNA", info["server"])
        self.assertEqual(fp.service_label(info["service"]), "Media renderer (UPnP)")

    def test_tls_fingerprint_stable_and_shaped(self):
        random32 = b"\x01" * 32
        ciphers = struct.pack("!HHH", 0x1301, 0x1302, 0x0A0A)  # last is GREASE
        # extensions: supported_groups (29, 23), ec_point_formats (0, 1)
        groups = struct.pack("!H", 29) + struct.pack("!H", 23)
        ext_groups = struct.pack("!H", len(groups) + 2) + struct.pack("!H", len(groups)) + groups
        ext_formats_val = bytes([2, 0, 1])
        ext_formats = struct.pack("!H", len(ext_formats_val)) + ext_formats_val
        exts = struct.pack("!H", 10) + ext_groups + struct.pack("!H", 11) + ext_formats
        body = (b"\x03\x03" + random32 + b"\x00" + struct.pack("!H", len(ciphers)) + ciphers
                + b"\x01\x00" + struct.pack("!H", len(exts)) + exts)
        record = b"\x16\x03\x01" + struct.pack("!H", len(body) + 4) + b"\x01" + \
            struct.pack("!I", len(body))[1:] + body
        fp1 = fp.parse_tls_fingerprint(record)
        self.assertTrue(fp1 and fp1.startswith("JA3:"))
        self.assertEqual(fp1, fp.parse_tls_fingerprint(record))  # deterministic
        self.assertEqual(len(fp1), len("JA3:") + 32)


class TestCaptureIntelligence(unittest.TestCase):
    def setUp(self):
        self.store = Store(["192.168.65.0/24"])
        self.cap = Capture(self.store)

    def _dev(self, ip):
        return {d["ip"]: d for d in self.store.list_devices()}[ip]

    def test_tcp_syn_fingerprint_and_vendor(self):
        from scapy.all import IP, TCP
        pkt = (_ether() / IP(src="192.168.65.50", dst="8.8.8.8", ttl=61)
               / TCP(sport=51000, dport=443, flags="S", window=65535,
                     options=[("MSS", 1460), ("NOP", None), ("WScale", 6),
                              ("NOP", None), ("NOP", None), ("Timestamp", (1, 0)),
                              ("SAckOK", b"")]))
        self.cap._handle(pkt)
        d = self._dev("192.168.65.50")
        self.assertTrue(d["vendor"].startswith("Apple"))
        self.assertIn("macOS / iOS", d["os_guess"])
        self.assertIn("tcp-fingerprint", d["sources"])

    def test_dhcp_fingerprint_sets_os_and_hostname(self):
        from scapy.all import BOOTP, DHCP, IP, UDP
        pkt = (_ether() / IP(src="192.168.65.51", dst="255.255.255.255")
               / UDP(sport=68, dport=67)
               / BOOTP(chaddr=APPLE_MAC)
               / DHCP(options=[("message-type", 1), ("hostname", "DESKTOP-TEST1"),
                               ("param_req_list", [1, 3, 6, 15, 249, 252]),
                               ("vendor_class_id", b"MSFT 5.0"),
                               ("requested_addr", "192.168.65.51"), "end"]))
        self.cap._handle(pkt)
        d = self._dev("192.168.65.51")
        self.assertEqual(d["hostname"], "DESKTOP-TEST1")
        self.assertEqual(d["os_guess"], "Windows")
        self.assertEqual(d["dhcp_vendor_class"], "MSFT 5.0")

    def test_http_user_agent_sets_android(self):
        from scapy.all import IP, TCP
        ua = ("Mozilla/5.0 (Linux; Android 13; Pixel 7) AppleWebKit/537.36 "
              "Chrome/120 Mobile Safari/537.36")
        payload = (f"GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: {ua}\r\n\r\n").encode()
        pkt = (_ether() / IP(src="192.168.65.52", dst="93.184.216.34")
               / TCP(sport=51001, dport=80, flags="PA", seq=1) / payload)
        self.cap._handle(pkt)
        d = self._dev("192.168.65.52")
        self.assertEqual(d["os_guess"], "Android")
        self.assertEqual(d["device_type"], "Smartphone Android")
        self.assertEqual(d["user_agent"], ua)

    def test_ssdp_notify_sets_service(self):
        from scapy.all import IP, UDP
        from scapy.packet import Raw
        payload = (b"NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
                   b"NT: urn:schemas-upnp-org:device:MediaRenderer:1\r\n"
                   b"SERVER: Linux/3.14 UPnP/1.0 DemoDLNA/1.0\r\n\r\n")
        pkt = (_ether() / IP(src="192.168.65.53", dst="239.255.255.250")
               / UDP(sport=1900, dport=1900) / Raw(load=payload))
        self.cap._handle(pkt)
        d = self._dev("192.168.65.53")
        self.assertIn("Media renderer (UPnP)", d["services"])
        self.assertIn("DemoDLNA", d["ssdp_server"])


class TestStoreInfoMergeAndPersistence(unittest.TestCase):
    def test_stronger_evidence_wins_and_drains(self):
        store = Store(["192.168.65.0/24"])
        store.set_device_info("192.168.65.60", mac=APPLE_MAC, source="tcp-fingerprint",
                              os_guess="Linux / Android", os_confidence=60,
                              device_type="Komputer/Android")
        store.set_device_info("192.168.65.60", source="user-agent",
                              os_guess="Apple iOS", os_confidence=94,
                              device_type="iPhone", user_agent="Mozilla iPhone")
        d = {x["ip"]: x for x in store.list_devices()}["192.168.65.60"]
        self.assertEqual(d["os_guess"], "Apple iOS")
        self.assertEqual(d["device_type"], "iPhone")
        self.assertTrue(d["vendor"].startswith("Apple"))
        drained = store.drain_device_info()
        self.assertEqual(len(drained), 1)
        self.assertEqual(drained[0]["os_guess"], "Apple iOS")
        self.assertEqual(store.drain_device_info(), [])

    def test_history_persist_and_seed(self):
        tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(tmpdir.cleanup)
        db = HistoryDB(os.path.join(tmpdir.name, "h.db"))
        self.addCleanup(db.close)
        db.upsert_device_info([{"ip": "192.168.65.61", "vendor": "Apple",
                                "os_guess": "Windows", "os_confidence": 86}])
        loaded = db.all_device_info()
        self.assertEqual(loaded["192.168.65.61"]["os_guess"], "Windows")
        store = Store(["192.168.65.0/24"])
        store.seed_device_info("192.168.65.61", loaded["192.168.65.61"])
        store.add_traffic("192.168.65.61", "up", 100, "8.8.8.8", 443, "TCP", None)
        d = {x["ip"]: x for x in store.list_devices()}["192.168.65.61"]
        self.assertTrue(d["vendor"].startswith("Apple"))
        self.assertEqual(d["os_guess"], "Windows")


if __name__ == "__main__":
    unittest.main()
