"""Tests for the persistent SQLite history (hourly aggregates, queries)."""
import os
import tempfile
import time
import unittest

from netwatch.history import HOUR, HistoryDB, hour_floor
from netwatch.store import Store


class TestHistoryDB(unittest.TestCase):
    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self.db = HistoryDB(os.path.join(self._tmpdir.name, "history.db"))
        self.t0 = hour_floor(time.time()) - 5 * HOUR

    def tearDown(self):
        self.db.close()
        self._tmpdir.cleanup()

    def test_record_accumulates_same_hour(self):
        self.db.record_traffic([("192.168.65.18", 100, 200, 3)], ts=self.t0)
        self.db.record_traffic([("192.168.65.18", 50, 60, 2)], ts=self.t0 + 600)
        rows = self.db.series("192.168.65.18", hours=6, now=self.t0 + 5 * HOUR)
        point = next(p for p in rows if p["ts"] == self.t0)
        self.assertEqual((point["bytes_up"], point["bytes_down"], point["packets"]), (150, 260, 5))

    def test_series_zero_fills_missing_hours(self):
        self.db.record_traffic([("192.168.65.18", 10, 10, 1)], ts=self.t0)
        rows = self.db.series("192.168.65.18", hours=4, now=self.t0 + 3 * HOUR)
        self.assertEqual(len(rows), 4)
        self.assertEqual([r["bytes_up"] for r in rows], [10, 0, 0, 0])

    def test_top_talkers_order_and_filter(self):
        self.db.record_traffic([("192.168.65.18", 1000, 0, 1), ("192.168.65.20", 0, 5000, 1)],
                                ts=self.t0)
        self.db.record_traffic([("192.168.65.99", 10**9, 0, 1)], ts=self.t0 - 30 * 86400)
        top = self.db.top_talkers(days=7, now=self.t0 + HOUR)
        self.assertEqual([r["ip"] for r in top], ["192.168.65.20", "192.168.65.18"])

    def test_domains_top(self):
        self.db.record_domains([("192.168.65.18", "youtube.com", 5, 900),
                                ("192.168.65.18", "google.com", 2, 100)], ts=self.t0)
        top = self.db.top_domains(ip="192.168.65.18", days=7, now=self.t0 + HOUR)
        self.assertEqual(top[0]["domain"], "youtube.com")
        self.assertEqual(top[0]["hits"], 5)

    def test_seen_registry_and_purge_keeps_audit(self):
        self.db.record_traffic([("192.168.65.18", 1, 1, 1)], ts=self.t0)
        self.db.record_traffic([("192.168.65.18", 1, 1, 1)], ts=self.t0 + 2 * HOUR)
        seen = self.db.all_seen()
        self.assertAlmostEqual(seen["192.168.65.18"], self.t0, delta=HOUR)
        self.db.log_audit("admin", "block", "192.168.65.18", "permanent", "ok")
        self.db.log_alert("offline", "192.168.65.18", "offline for 31m", "telegram")
        self.db.purge()
        self.assertEqual(self.db.all_seen(), {})
        self.assertEqual(self.db.list_alerts(), [])
        self.assertEqual(len(self.db.list_audit()), 1)  # audit survives purge

    def test_alert_dedup_lookup(self):
        self.db.log_alert("forbidden", "192.168.65.18", "gambling:slot88.com", "telegram")
        self.assertIsNotNone(self.db.recent_alert_ts("forbidden", "192.168.65.18", "gambling:slot88.com"))
        self.assertIsNone(self.db.recent_alert_ts("forbidden", "192.168.65.18", "gambling:lain.com"))


class TestIspEvents(unittest.TestCase):
    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self.db = HistoryDB(os.path.join(self._tmpdir.name, "history.db"))
        self.t0 = 1_700_000_000.0

    def tearDown(self):
        self.db.close()
        self._tmpdir.cleanup()

    def test_log_list_and_summary(self):
        t = self.t0
        self.db.log_isp_event("isp_down", "ether1-WAN", "103.131.245.33",
                              "Gateway tidak menjawab ping", "ether1-WAN down", ts=t)
        self.db.log_isp_event("isp_failover", "ether2-INDIHOME", "192.168.100.1",
                              "Default route berpindah", "failover ether1-WAN -> ether2-INDIHOME", ts=t + 60)
        self.db.log_isp_event("isp_up", "ether1-WAN", "103.131.245.33",
                              "Normal", "ether1-WAN up after 30m0s", ts=t + 1800)
        events = self.db.list_isp_events(limit=10, days=7, now=t + 3600)
        self.assertEqual([e["kind"] for e in events], ["isp_up", "isp_failover", "isp_down"])
        summary = self.db.isp_summary(days=7, now=t + 3600)
        self.assertEqual(summary["failovers"], 1)
        st = summary["interfaces"]["ether1-WAN"]
        self.assertEqual(st["downtime_seconds"], 1800)
        self.assertEqual(st["down_count"], 1)
        self.assertFalse(st["currently_down"])

    def test_currently_down_adds_open_interval(self):
        self.db.log_isp_event("isp_down", "ether2-INDIHOME", "192.168.100.1", "cause", "down", ts=self.t0)
        summary = self.db.isp_summary(days=7, now=self.t0 + 600)
        st = summary["interfaces"]["ether2-INDIHOME"]
        self.assertTrue(st["currently_down"])
        self.assertEqual(st["downtime_seconds"], 600)

    def test_purge_clears_isp_events(self):
        self.db.log_isp_event("isp_down", "ether1-WAN", "", "cause", "detail", ts=self.t0)
        self.db.purge()
        self.assertEqual(self.db.list_isp_events(now=self.t0 + 10), [])


class TestStoreDeltas(unittest.TestCase):
    def test_drain_deltas_feed_recorder(self):
        tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(tmpdir.cleanup)
        db = HistoryDB(os.path.join(tmpdir.name, "h.db"))
        self.addCleanup(db.close)
        store = Store(["192.168.65.0/24"])
        store.add_traffic("192.168.65.18", "up", 300, "8.8.8.8", 443, "TCP", None)
        store.add_traffic("192.168.65.18", "down", 900, "8.8.8.8", 443, "TCP", None)
        store.add_domain("192.168.65.18", "youtube.com", "dns")
        traffic, domains = store.drain_deltas()
        self.assertEqual(traffic, [("192.168.65.18", 300, 900, 2)])
        self.assertIn(("192.168.65.18", "youtube.com", 1, 0), domains)
        self.assertEqual(store.drain_deltas(), ([], []))  # drained
        db.record_traffic(traffic)
        db.record_domains(domains)
        top = db.top_talkers(days=1)
        self.assertEqual(top[0]["bytes_down"], 900)


if __name__ == "__main__":
    unittest.main()
