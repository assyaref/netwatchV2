"""Tests for MikroTik block/unblock with a mocked REST layer."""
import unittest
from unittest import mock

from netwatch import router


class FakeRest:
    """Records calls and plays back canned RouterOS REST responses."""

    def __init__(self, rules_exist=True, entries=None, add_error=None):
        self.calls = []
        self.rules_exist = rules_exist
        self.entries = entries or []
        self.add_error = add_error

    def __call__(self, method, path, body=None, query=None):
        self.calls.append((method, path, body, query))
        if path == "ip/firewall/filter/print":
            if self.rules_exist:
                chain = (query or {}).get("chain", "forward")
                return [{"chain": chain, "action": "drop",
                         "address-list": "netwatch_blocked", ".id": "*1"}]
            return []
        if path == "ip/firewall/filter/add":
            return {}
        if path == "ip/firewall/address-list/print":
            return self.entries
        if path == "ip/firewall/address-list/add":
            if self.add_error:
                raise router.RouterError(self.add_error)
            return {}
        if path == "ip/firewall/address-list/remove":
            return {}
        raise AssertionError(f"unexpected REST path {method} {path}")

    def find(self, method, suffix):
        return [c for c in self.calls if c[0] == method and c[1].endswith(suffix)]


class TestRouterBlock(unittest.TestCase):
    def run_block(self, fake, *args, **kwargs):
        audits = []
        with mock.patch.object(router, "_rest", fake), \
                mock.patch.object(router, "_audit", lambda *a: audits.append(a)):
            result = router.block_ip(*args, **kwargs)
        return result, audits

    def test_block_permanent_ensures_rules_and_no_timeout(self):
        fake = FakeRest(rules_exist=True)
        result, audits = self.run_block(fake, "192.168.65.18", user="admin")
        self.assertTrue(result["ok"])
        adds = fake.find("POST", "address-list/add")
        self.assertEqual(len(adds), 1)
        body = adds[0][2]
        self.assertEqual(body["address"], "192.168.65.18")
        self.assertNotIn("timeout", body)
        self.assertEqual(fake.find("POST", "filter/add"), [])  # rules already there
        self.assertEqual(audits[-1][1], "block")
        self.assertEqual(audits[-1][-1], "ok")

    def test_block_temporary_sets_timeout(self):
        fake = FakeRest()
        result, _ = self.run_block(fake, "192.168.65.18", user="admin", duration_minutes=90)
        self.assertTrue(result["ok"])
        self.assertTrue(result["temporary"])
        self.assertEqual(result["timeout"], "01:30:00")
        self.assertEqual(fake.find("POST", "address-list/add")[0][2]["timeout"], "01:30:00")

    def test_missing_rules_are_created(self):
        fake = FakeRest(rules_exist=False)
        result, _ = self.run_block(fake, "192.168.65.18", user="admin")
        self.assertTrue(result["ok"])
        adds = fake.find("POST", "filter/add")
        self.assertEqual(len(adds), 2)  # forward + input
        self.assertEqual({c[2]["chain"] for c in adds}, {"forward", "input"})
        for c in adds:
            self.assertEqual(c[2]["address-list"], "netwatch_blocked")
            self.assertEqual(c[2]["action"], "drop")

    def test_already_blocked_is_ok(self):
        fake = FakeRest(add_error="400: already have such entry")
        result, _ = self.run_block(fake, "192.168.65.18", user="admin")
        self.assertTrue(result["ok"])
        self.assertTrue(result.get("already"))

    def test_block_invalid_ip(self):
        fake = FakeRest()
        result, audits = self.run_block(fake, "bukan-ip", user="admin")
        self.assertFalse(result["ok"])
        self.assertIn("invalid", result["error"])
        self.assertEqual(fake.calls, [])  # no REST traffic for garbage input
        self.assertEqual(audits[-1][-1].startswith("invalid"), True)

    def test_unblock_deletes_matching_entry(self):
        fake = FakeRest(entries=[{".id": "*1F", "address": "192.168.65.18", "comment": "", "timeout": "", "dynamic": ""},
                                 {".id": "*20", "address": "192.168.65.19", "comment": "", "timeout": "", "dynamic": ""}])
        audits = []
        with mock.patch.object(router, "_rest", fake), \
                mock.patch.object(router, "_audit", lambda *a: audits.append(a)):
            result = router.unblock_ip("192.168.65.18", user="admin")
        self.assertTrue(result["ok"])
        deletes = fake.find("DELETE", "address-list/remove")
        self.assertEqual(len(deletes), 1)
        self.assertEqual(deletes[0][2], {"numbers": "*1F"})
        self.assertEqual(audits[-1][1], "unblock")

    def test_unblock_not_found(self):
        fake = FakeRest(entries=[])
        with mock.patch.object(router, "_rest", fake), \
                mock.patch.object(router, "_audit", lambda *a: None):
            result = router.unblock_ip("192.168.65.18", user="admin")
        self.assertFalse(result["ok"])
        self.assertIn("not in the blocked list", result["error"])
        self.assertEqual(fake.find("DELETE", "address-list/remove"), [])

    def test_fmt_timeout(self):
        self.assertIsNone(router._fmt_timeout(0))
        self.assertIsNone(router._fmt_timeout(-5))
        self.assertEqual(router._fmt_timeout(60), "01:00:00")
        self.assertEqual(router._fmt_timeout(1500), "1d01:00:00")


if __name__ == "__main__":
    unittest.main()
