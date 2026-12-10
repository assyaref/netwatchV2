"""Regression tests for MikroTik TZSP streaming (other devices' traffic).

Real MikroTik /tool sniffer streaming datagrams look like:
    01 00 00 01 01 <Ethernet frame>                  (no optional tags)
    01 00 00 01 02 04 <4 bytes> 01 <Ethernet frame>  (one tagged field)
The previous parser ignored the per-tag length byte and parsed the Ethernet
frame as a raw IP packet, so no other device was ever recorded.
"""
import socket
import time
import unittest

from netwatch.capture import Capture, TzspReceiver, parse_tzsp
from netwatch.store import Store


def eth_frame(src="aa:bb:cc:dd:ee:50", dst="aa:bb:cc:dd:ee:01", payload_len=100):
    from scapy.layers.inet import IP, TCP
    from scapy.layers.l2 import Ether

    pkt = Ether(src=src, dst=dst) / IP(src="192.168.1.50", dst="8.8.8.8") / TCP(dport=443)
    return bytes(pkt / (b"\x00" * payload_len))


def tzsp(frame: bytes, tags: bytes = b"\x01") -> bytes:
    # version=1, type=0 (received), encapsulated protocol=1 (Ethernet)
    return b"\x01\x00\x00\x01" + tags + frame


class TestParseTzsp(unittest.TestCase):
    def test_mikrotik_minimal_no_tags(self):
        frame = eth_frame()
        proto, inner = parse_tzsp(tzsp(frame))
        self.assertEqual(proto, 1)
        self.assertEqual(inner, frame)

    def test_tagged_field_has_length_byte(self):
        frame = eth_frame()
        tagged = b"\x02\x04\xde\xad\xbe\xef\x01"  # tag 2, len 4, value, END
        proto, inner = parse_tzsp(tzsp(frame, tags=tagged))
        self.assertEqual(inner, frame)

    def test_padding_and_multiple_tags(self):
        frame = eth_frame()
        tags = b"\x00\x0a\x03PKT\x0d\x04\x00\x00\x00\x2a\x01"
        _proto, inner = parse_tzsp(tzsp(frame, tags=tags))
        self.assertEqual(inner, frame)

    def test_truncated_or_missing_end_returns_none(self):
        self.assertIsNone(parse_tzsp(b""))
        self.assertIsNone(parse_tzsp(b"\x01\x00\x00\x01"))
        self.assertIsNone(parse_tzsp(b"\x01\x00\x00\x01\x02\x04\xde"))


class TestTzspFeedsStore(unittest.TestCase):
    def test_other_device_traffic_is_recorded(self):
        store = Store(["192.168.1.0/24"])
        cap = Capture(store)
        self.assertTrue(cap.handle_tzsp_datagram(tzsp(eth_frame())))
        devs = {d["ip"]: d for d in store.list_devices()}
        self.assertIn("192.168.1.50", devs)  # device that is NOT this PC
        self.assertGreater(devs["192.168.1.50"]["bytes_up"], 0)
        self.assertEqual(devs["192.168.1.50"]["mac"], "aa:bb:cc:dd:ee:50")
        self.assertEqual(cap.stats()["tzsp_packets"], 1)
        self.assertIn("192.168.1.50", cap.stats()["local_ips"])

    def test_garbage_datagram_ignored(self):
        cap = Capture(Store(["192.168.1.0/24"]))
        self.assertFalse(cap.handle_tzsp_datagram(b"not tzsp at all........"))


class TestTzspReceiverUdp(unittest.TestCase):
    def test_receiver_over_real_udp_socket(self):
        store = Store(["192.168.1.0/24"])
        cap = Capture(store)
        rx = TzspReceiver(cap, host="127.0.0.1", port=0)
        rx.start()
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.sendto(tzsp(eth_frame()), ("127.0.0.1", rx.port))
            deadline = time.time() + 5
            while time.time() < deadline and "192.168.1.50" not in store.devices:
                time.sleep(0.05)
            self.assertIn("192.168.1.50", store.devices)
            self.assertGreaterEqual(rx.stats()["tzsp_packets"], 1)
        finally:
            rx.stop()


if __name__ == "__main__":
    unittest.main()
