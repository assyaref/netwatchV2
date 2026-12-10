"""Tests for custom IP names (labels): persistence, clearing, validation,
cache, and surfacing in Store summaries (device list / detail API)."""
import os
import tempfile
import unittest

from netwatch import labels
from netwatch.store import Store


class TestLabels(unittest.TestCase):
    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self._orig = labels.F
        labels.F = os.path.join(self._tmpdir.name, "labels.json")
        labels._cache = None
        labels._cache_mtime = None

    def tearDown(self):
        labels.F = self._orig
        labels._cache = None
        labels._cache_mtime = None
        self._tmpdir.cleanup()

    def test_set_get_and_persist(self):
        self.assertEqual(labels.set_label("192.168.65.18", "Kasir-1"), "Kasir-1")
        self.assertEqual(labels.get_label("192.168.65.18"), "Kasir-1")
        # simulate restart: drop the in-memory cache, reload from disk
        labels._cache = None
        labels._cache_mtime = None
        self.assertEqual(labels.get_label("192.168.65.18"), "Kasir-1")

    def test_name_trimmed_and_capped(self):
        out = labels.set_label("192.168.65.18", "  PC   Ruang  Meeting  ")
        self.assertEqual(out, "PC Ruang Meeting")
        long_name = "x" * 200
        self.assertEqual(len(labels.set_label("192.168.65.19", long_name)), labels.MAX_NAME_LEN)

    def test_empty_name_clears_label(self):
        labels.set_label("192.168.65.18", "Kasir-1")
        self.assertIsNone(labels.set_label("192.168.65.18", "   "))
        self.assertIsNone(labels.get_label("192.168.65.18"))
        self.assertEqual(labels.all_labels(), {})

    def test_invalid_ip_rejected(self):
        for bad in ("bukan-ip", "192.168.65.999", "", "::1"):
            with self.assertRaises(ValueError):
                labels.set_label(bad, "Apa Saja")

    def test_corrupt_file_starts_empty(self):
        with open(labels.F, "w") as fh:
            fh.write("{rusak bukan json")
        labels._cache = None
        labels._cache_mtime = None
        self.assertEqual(labels.all_labels(), {})

    def test_store_summary_includes_label(self):
        labels.set_label("192.168.65.18", "Kasir-1")
        store = Store(["192.168.65.0/24"])
        store.add_traffic("192.168.65.18", "up", 1200, "8.8.8.8", 443, "TCP", None)
        devs = {d["ip"]: d for d in store.list_devices()}
        self.assertEqual(devs["192.168.65.18"]["label"], "Kasir-1")
        detail = store.device_detail("192.168.65.18")
        self.assertEqual(detail["label"], "Kasir-1")


if __name__ == "__main__":
    unittest.main()
