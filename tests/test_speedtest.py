"""Speedtest engine/manager and its history persistence."""
import os
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from netwatch import speedtest
from netwatch.history import HistoryDB


def _fake_worker(bytes_per_tick):
    def worker(stop, deadline, counter):
        while not stop.is_set() and time.monotonic() < deadline:
            counter.add(bytes_per_tick)
            time.sleep(0.02)
    return worker


def _hooks():
    return speedtest.Hooks(
        ping_fn=lambda n: [10.0, 12.0, 11.0, 30.0][:n],
        download_worker=_fake_worker(125_000),   # 125000 B / 20ms = 50 Mbps / worker
        upload_worker=_fake_worker(62_500),     # 25 Mbps / worker
    )


def _fast_config():
    return speedtest.SpeedTestConfig(ping_samples=4, workers=2, download_seconds=0.6,
                                     upload_seconds=0.6, warmup_seconds=0.2)


class TestRunSpeedtest(unittest.TestCase):
    def test_full_run_measures_all_metrics(self):
        result = speedtest.run_speedtest(_fast_config(), _hooks(),
                                         interface="ether1-WAN", gateway="103.131.245.33")
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["interface"], "ether1-WAN")
        self.assertEqual(result["ping_ms"], 10.0)  # min sample
        self.assertAlmostEqual(result["jitter_ms"], 7.33, places=2)
        # 2 workers at ~50 Mbps each, warmup excluded: allow generous tolerance
        self.assertGreater(result["download_bps"], 30_000_000)
        self.assertGreater(result["upload_bps"], 10_000_000)
        self.assertLess(result["upload_bps"], result["download_bps"])
        self.assertGreater(result["bytes_down"], 0)
        self.assertGreater(result["bytes_up"], 0)
        self.assertIsNotNone(result["finished_at"])

    def test_no_traffic_is_an_error(self):
        hooks = speedtest.Hooks(ping_fn=lambda n: [],
                                download_worker=lambda s, d, c: None,
                                upload_worker=lambda s, d, c: None)
        result = speedtest.run_speedtest(_fast_config(), hooks)
        self.assertEqual(result["status"], "error")
        self.assertTrue(result["error"])

    def test_cancelled_run(self):
        stop = threading.Event()
        stop.set()
        result = speedtest.run_speedtest(_fast_config(), _hooks(), stop=stop)
        self.assertEqual(result["status"], "cancelled")


class TestSpeedTestManager(unittest.TestCase):
    def _manager(self, results):
        return speedtest.SpeedTestManager(on_result=results.append,
                                          config=_fast_config(), hooks=_hooks())

    def test_start_busy_finish_and_callback(self):
        results = []
        mgr = self._manager(results)
        snap = mgr.start(interface="ether1-WAN")
        self.assertEqual(snap["state"], "running")
        with self.assertRaises(speedtest.SpeedTestBusy):
            mgr.start(interface="ether1-WAN")
        mgr._thread.join(timeout=15)
        snap = mgr.snapshot()
        self.assertEqual(snap["state"], "done")
        self.assertIsNotNone(snap["result"])
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["status"], "ok")
        # a second test can start after the first completes
        mgr.start(interface="ether1-WAN")
        mgr._thread.join(timeout=15)
        self.assertEqual(mgr.snapshot()["state"], "done")
        self.assertEqual(len(results), 2)

    def test_auto_start_is_throttled(self):
        mgr = self._manager([])
        mgr.start(auto=True)
        mgr._thread.join(timeout=15)
        with self.assertRaises(speedtest.SpeedTestBusy):
            mgr.start(auto=True)
        # manual start is not throttled
        mgr.start(auto=False)
        mgr._thread.join(timeout=15)
        self.assertEqual(mgr.snapshot()["state"], "done")


class TestSpeedtestHistory(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = HistoryDB(os.path.join(self.tmp.name, "h.db"))
        self.row = {"ts": 1000.0, "interface": "ether1-WAN", "gateway": "103.131.245.33",
                    "download_bps": 96_700_000.0, "upload_bps": 93_400_000.0,
                    "ping_ms": 3.0, "jitter_ms": 1.0, "bytes_down": 1000,
                    "bytes_up": 2000, "duration_s": 21.0, "error": ""}

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    def test_record_and_latest_per_interface(self):
        self.db.record_speedtest(self.row)
        newer = dict(self.row, ts=2000.0, download_bps=50_000_000.0)
        self.db.record_speedtest(newer)
        self.db.record_speedtest(dict(self.row, interface="ether2-INDIHOME",
                                      ts=1500.0, download_bps=20_000_000.0))
        latest = self.db.latest_speedtests()
        self.assertEqual(latest["ether1-WAN"]["download_bps"], 50_000_000.0)
        self.assertEqual(latest["ether2-INDIHOME"]["download_bps"], 20_000_000.0)
        self.assertEqual(len(self.db.list_speedtests()), 3)

    def test_purge_clears_speedtests(self):
        self.db.record_speedtest(self.row)
        self.db.purge()
        self.assertEqual(self.db.latest_speedtests(), {})


if __name__ == "__main__":
    unittest.main()
