"""Tests for MikroTik block/unblock with a mocked REST layer."""
import unittest
from unittest import mock

from netwatch import router


class FakeRest:
    """Records calls and plays back canned RouterOS REST responses."""

    def __init__(self, rules_exist=True, entries=None, add_error=None,
                 interfaces=None, addresses=None, routes=None, ping_map=None,
                 fail_paths=(), fail_delete=False):
        self.calls = []
        self.rules_exist = rules_exist
        self.entries = entries or []
        self.add_error = add_error
        self.interfaces = interfaces or []
        self.addresses = addresses or []
        self.routes = routes or []
        self.ping_map = ping_map or {}
        self.fail_paths = set(fail_paths)
        self.fail_delete = fail_delete
        self.filter_rules = []

    def __call__(self, method, path, body=None, query=None):
        self.calls.append((method, path, body, query))
        if path in self.fail_paths:
            raise router.RouterError("router HTTP 400: Bad Request detail-contoh")
        if path == "ip/firewall/filter":
            chain = (query or {}).get("chain", "forward")
            base = [{"chain": chain, "action": "drop",
                     "src-address-list": "netwatch_blocked", ".id": "*1"}] if self.rules_exist else []
            return base + [r for r in self.filter_rules if r.get("chain") == chain]
        if path == "ip/firewall/filter/add":
            rule = dict(body or {})
            rule[".id"] = f"*9{len(self.filter_rules)}"
            self.filter_rules.append(rule)
            return {}
        if path.startswith("ip/firewall/filter/") and method == "DELETE":
            rid = path.rsplit("/", 1)[-1]
            self.filter_rules = [r for r in self.filter_rules if r.get(".id") != rid]
            return {}
        if path == "ip/firewall/address-list":
            return self.entries
        if path == "ip/firewall/address-list/add":
            if self.add_error:
                raise router.RouterError(self.add_error)
            return {}
        if path == "ip/firewall/address-list/remove":
            wanted = str((body or {}).get(".id") or (body or {}).get("numbers") or "")
            self.entries = [e for e in self.entries
                            if e.get(".id") not in {x.strip() for x in wanted.split(",")}]
            return {}
        if path.startswith("ip/firewall/address-list/") and method == "DELETE":
            if self.fail_delete:
                raise router.RouterError("router HTTP 405: Method Not Allowed")
            entry_id = path.rsplit("/", 1)[-1]
            self.entries = [e for e in self.entries if e.get(".id") != entry_id]
            return {}
        if path == "interface":
            return self.interfaces
        if path == "ip/address":
            return self.addresses
        if path == "ip/route":
            return self.routes
        if path == "tool/ping":
            return self.ping_map.get(body.get("address"), [])
        if path == "system/resource":
            return {"uptime": "12d18h24m10s", "board-name": "E50UG"}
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
            self.assertEqual(c[2]["src-address-list"], "netwatch_blocked")
            self.assertNotIn("address-list", c[2])  # plain address-list is NOT a matcher
            self.assertEqual(c[2]["action"], "drop")

    def test_broken_blanket_drop_rules_are_replaced_with_scoped_ones(self):
        fake = FakeRest(rules_exist=False)
        fake.filter_rules = [
            {"chain": "forward", "action": "drop", ".id": "*B1",
             "comment": "NETWATCH blocked devices (forward)"},
            {"chain": "input", "action": "drop", ".id": "*B2",
             "comment": "NETWATCH blocked devices (input)"},
        ]
        result, _ = self.run_block(fake, "192.168.65.18", user="admin")
        self.assertTrue(result["ok"], result)
        # blanket rules deleted, scoped replacements created and verified
        deletes = [c for c in fake.calls if c[0] == "DELETE" and c[1].startswith("ip/firewall/filter/")]
        self.assertEqual(len(deletes), 2)
        self.assertEqual(len(fake.filter_rules), 2)
        for r in fake.filter_rules:
            self.assertEqual(r.get("src-address-list"), "netwatch_blocked")
            self.assertNotIn("address-list", r)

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
        self.assertEqual(result["removed"], 1)
        deletes = fake.find("DELETE", "ip/firewall/address-list/*1F")
        self.assertEqual(len(deletes), 1)
        self.assertEqual([e[".id"] for e in fake.entries], ["*20"])  # verified gone
        self.assertEqual(audits[-1][1], "unblock")

    def test_unblock_removes_duplicates_via_post_fallback(self):
        fake = FakeRest(
            entries=[{".id": "*1", "address": "192.168.65.18"},
                     {".id": "*2", "address": "192.168.65.18"},
                     {".id": "*3", "address": "192.168.65.19"}],
            fail_delete=True)
        with mock.patch.object(router, "_rest", fake), \
                mock.patch.object(router, "_audit", lambda *a: None):
            result = router.unblock_ip("192.168.65.18", user="admin")
        self.assertTrue(result["ok"])
        self.assertEqual(result["removed"], 2)
        self.assertEqual([e[".id"] for e in fake.entries], ["*3"])

    def test_unblock_not_found_is_already_unblocked(self):
        fake = FakeRest(entries=[])
        with mock.patch.object(router, "_rest", fake), \
                mock.patch.object(router, "_audit", lambda *a: None):
            result = router.unblock_ip("192.168.65.18", user="admin")
        self.assertTrue(result["ok"])  # idempotent: device already free
        self.assertTrue(result["already"])
        self.assertEqual(fake.find("DELETE", "ip/firewall/address-list/*"), [])

    def test_fmt_timeout(self):
        self.assertIsNone(router._fmt_timeout(0))
        self.assertIsNone(router._fmt_timeout(-5))
        self.assertEqual(router._fmt_timeout(60), "01:00:00")
        self.assertEqual(router._fmt_timeout(1500), "1d01:00:00")


class TestIspStatus(unittest.TestCase):
    def setUp(self):
        router._isp_cache.update(ts=0.0, data=None)
        router._isp_prev.clear()
        router._isp_hist.clear()

    def _fake(self):
        return FakeRest(
            interfaces=[
                {"name": "ether1-WAN", "comment": "INTERNET ISP HOSNET", "type": "ether",
                 "running": "true", "disabled": "false", "rx-byte": "123456789", "tx-byte": "987654"},
                {"name": "ether2-INDIHOME", "comment": "", "type": "ether",
                 "running": "true", "disabled": "false", "rx-byte": "555", "tx-byte": "777"},
                {"name": "ether4-LAN", "comment": "LAN LT.2", "type": "ether",
                 "running": "true", "disabled": "false", "rx-byte": "999", "tx-byte": "999"},
            ],
            addresses=[
                {"interface": "ether1-WAN", "address": "103.131.238.66/29", "disabled": "true"},
                {"interface": "ether1-WAN", "address": "103.131.245.34/29", "disabled": "false"},
                {"interface": "ether2-INDIHOME", "address": "192.168.100.242/24"},
                {"interface": "ether4-LAN", "address": "192.168.65.3/24"},
            ],
            routes=[
                {"dst-address": "0.0.0.0/0", "gateway": "103.131.238.65", "distance": "1", "active": "true",
                 "gateway-status": "103.131.238.65 via ether1-WAN reachable"},
                {"dst-address": "0.0.0.0/0", "gateway": "192.168.100.1", "distance": "2", "active": "false"},
                {"dst-address": "103.131.238.64/29", "gateway": "", "gateway-status": "ether1-WAN reachable", "active": "true"},
                {"dst-address": "192.168.100.0/24", "gateway": "ether2-INDIHOME", "active": "true"},
                {"dst-address": "192.168.65.0/24", "gateway": "", "in-interface": "ether4-LAN", "active": "true"},
            ],
            ping_map={
                "103.131.238.65": [{"time": "1ms200us"}, {"time": "0ms800us"}, {"time": "2ms"}],
                "192.168.100.1": [{"time": "5ms"}],
            },
        )

    def test_two_isps_active_gateway_latency_and_cache(self):
        fake = self._fake()
        with mock.patch.object(router, "_rest", fake):
            data = router.isp_status()
            self.assertTrue(data["ok"])
            self.assertEqual([i["name"] for i in data["isps"]],
                             ["ether1-WAN", "ether2-INDIHOME", "ether4-LAN"])
            primary, secondary, lan = data["isps"]
            self.assertTrue(primary["default_active"])
            self.assertEqual(primary["health"], "active")
            self.assertEqual(secondary["health"], "standby")
            self.assertEqual(primary["gateway"], "103.131.238.65")
            self.assertEqual(primary["addresses"], ["103.131.245.34/29"])  # disabled address filtered
            self.assertEqual(primary["comment"], "INTERNET ISP HOSNET")
            self.assertEqual(primary["rx_bytes"], 123456789)
            self.assertAlmostEqual(primary["ping"]["avg_ms"], 1.33, places=2)
            self.assertEqual(primary["ping"]["target"], "103.131.238.65")
            self.assertFalse(secondary["default_active"])
            self.assertEqual(secondary["gateway"], "192.168.100.1")
            self.assertEqual(secondary["ping"]["avg_ms"], 5.0)
            self.assertEqual(primary["kind"], "wan")
            self.assertEqual(primary["routing_table"], "main")
            self.assertEqual(primary["uptime"], "12d18h24m10s")
            self.assertIsNone(primary["rx_bps"])  # first sample: no delta yet
            self.assertEqual(len(primary["history"]), 1)
            self.assertEqual(lan["kind"], "lan")
            self.assertEqual(lan["health"], "active")  # running LAN is shown Aktif
            self.assertEqual(lan["routing_table"], "LAN")
            for _m, _p, body, _q in fake.find("POST", "tool/ping"):
                self.assertEqual(set(body.keys()), {"address", "count"})  # minimal body only
            calls_after_first = len(fake.calls)
            router.isp_status()  # cached: no new REST traffic
            self.assertEqual(len(fake.calls), calls_after_first)
            router.isp_status(force=True)  # bypasses cache
            self.assertGreater(len(fake.calls), calls_after_first)

    def test_section_failure_degrades_gracefully(self):
        fake = self._fake()
        fake.fail_paths = {"interface"}
        with mock.patch.object(router, "_rest", fake):
            data = router.isp_status(force=True)
        self.assertTrue(data["ok"])
        self.assertEqual(len(data["errors"]), 1)
        self.assertIn("interface:", data["errors"][0])
        # WANs synthesized from default routes still show with active gateway
        self.assertEqual({i["name"] for i in data["isps"]}, {"ether1-WAN", "ether2-INDIHOME"})

    def test_health_degraded_and_down(self):
        # active route but 100% ping loss -> degraded, not active
        fake = self._fake()
        fake.ping_map["103.131.238.65"] = [{"loss": "100"}]
        with mock.patch.object(router, "_rest", fake):
            data = router.isp_status(force=True)
        self.assertEqual(data["isps"][0]["health"], "degraded")
        # interface not running -> down regardless of route/ping
        fake2 = self._fake()
        fake2.interfaces[0]["running"] = "false"
        with mock.patch.object(router, "_rest", fake2):
            data2 = router.isp_status(force=True)
        self.assertEqual(data2["isps"][0]["health"], "down")

    def test_duration_parsing(self):
        self.assertAlmostEqual(router._duration_ms("1s2ms3us"), 1002.003, places=3)
        self.assertAlmostEqual(router._duration_ms("10ms"), 10.0)
        self.assertAlmostEqual(router._duration_ms("234us"), 0.234)
        self.assertIsNone(router._duration_ms(""))

    def test_unconfigured_router(self):
        with mock.patch.object(router, "_rest", side_effect=router.RouterError("router not configured")):
            data = router.isp_status(force=True)
        self.assertFalse(data["ok"])
        self.assertEqual(data["isps"], [])


class TestDeviceInventory(unittest.TestCase):
    def setUp(self):
        router._inv_cache.update(ts=0.0, data=None)

    def test_merges_lease_arp_and_wireless_by_mac(self):
        calls = []

        def fake_rest(method, path, body=None, query=None):
            calls.append((method, path))
            if path == "ip/dhcp-server/lease":
                return [{"address": "192.168.65.18", "mac-address": "3C:07:54:11:22:33",
                         "host-name": "iphone-budi", "last-seen": "5m", "status": "bound",
                         "server": "dhcp1", "actual-interface": "ether4-LAN"}]
            if path == "ip/arp":
                return [{"address": "192.168.65.18", "mac-address": "3C:07:54:11:22:33",
                         "interface": "ether4-LAN", "dynamic": "true"},
                        {"address": "192.168.65.20", "mac-address": "00:11:22:33:44:55",
                         "interface": "ether4-LAN", "dynamic": "false"}]
            if path == "interface/wireless/registration-table":
                return [{"mac-address": "3C:07:54:11:22:33", "interface": "wlan1",
                         "signal-strength": "-52dBm", "frequency": "5180",
                         "tx-rate": "150Mbps", "rx-rate": "72Mbps", "last-activity": "30s"}]
            raise AssertionError(f"unexpected {method} {path}")

        with mock.patch.object(router, "_rest", fake_rest):
            data = router.device_inventory()
            self.assertTrue(data["ok"])
            self.assertEqual([d["ip"] for d in data["devices"]], ["192.168.65.18", "192.168.65.20"])
            dev = data["devices"][0]
            self.assertEqual(dev["hostname"], "iphone-budi")
            self.assertEqual(dev["router"]["dhcp_status"], "bound")
            self.assertEqual(dev["router"]["arp_interface"], "ether4-LAN")
            self.assertEqual(dev["wifi"]["band"], "5 GHz")
            self.assertEqual(dev["wifi"]["signal_dbm"], -52)
            self.assertIsNone(data["devices"][1]["wifi"])
            # all reads use menu paths, never GET .../print
            self.assertTrue(all(not p.endswith("/print") for _m, p in calls))
            calls_after = len(calls)
            router.device_inventory()  # cached
            self.assertEqual(len(calls), calls_after)

    def test_all_sections_fail(self):
        def fake_rest(method, path, body=None, query=None):
            raise router.RouterError("router HTTP 401: Unauthorized")

        with mock.patch.object(router, "_rest", fake_rest):
            data = router.device_inventory(force=True)
        self.assertFalse(data["ok"])
        self.assertEqual(data["devices"], [])


class TestBaseUrl(unittest.TestCase):
    def test_http_default_and_https_preserved(self):
        self.assertEqual(router._base_url({"host": "192.168.65.3"}), "http://192.168.65.3")
        self.assertEqual(router._base_url({"host": "https://192.168.65.3"}), "https://192.168.65.3")
        self.assertEqual(router._base_url({"host": "https://192.168.65.3/"}), "https://192.168.65.3")
        self.assertEqual(router._base_url({"host": "http://192.168.65.3:8080"}), "http://192.168.65.3:8080")


if __name__ == "__main__":
    unittest.main()
