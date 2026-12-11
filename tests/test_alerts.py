"""Tests for alert rules, config masking, classification, and senders."""
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from netwatch import alerts as alertmod
from netwatch.history import HistoryDB
from netwatch.store import Store

CFG = {"enabled": True, "bandwidth_threshold_bps": 1000, "offline_minutes": 30}


class FakeSender:
    def __init__(self):
        self.calls = []

    def __call__(self, cfg, title, body):
        self.calls.append((title, body))
        return {"telegram": [True, ""]}

    def kinds(self):
        return [c[0] for c in self.calls]


class TestClassifyAndConfig(unittest.TestCase):
    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self._orig = alertmod.CONFIG_FILE
        alertmod.CONFIG_FILE = Path(self._tmpdir.name) / "alerts.json"

    def tearDown(self):
        alertmod.CONFIG_FILE = self._orig
        self._tmpdir.cleanup()

    def test_classify(self):
        self.assertEqual(alertmod.classify_domain("slot-gacor88.com"), "gambling")
        self.assertEqual(alertmod.classify_domain("www.nordvpn.com"), "proxy-vpn")
        self.assertEqual(alertmod.classify_domain("m.casinobonus.example"), "gambling")
        self.assertIsNone(alertmod.classify_domain("www.youtube.com"))
        self.assertIsNone(alertmod.classify_domain("mail.google.com"))
        # legitimate services whose names contain "proxy" must not alert
        self.assertIsNone(alertmod.classify_domain("api.flightproxy.teams.microsoft.com"))
        self.assertIsNone(alertmod.classify_domain("api-apac.flightproxy.teams.microsoft.com"))
        self.assertIsNone(alertmod.classify_domain("ld-proxy-cf.gs.talon-sec.com"))

    def test_config_roundtrip_and_masking(self):
        alertmod.save_config({"enabled": True, "telegram_token": "SECRETTOKEN",
                              "telegram_chat_id": "123", "bandwidth_threshold_bps": 5_000_000})
        cfg = alertmod.load_config()
        self.assertTrue(cfg["enabled"])
        self.assertEqual(cfg["telegram_token"], "SECRETTOKEN")
        view = alertmod.config_view()
        self.assertNotIn("telegram_token", view)
        self.assertTrue(view["telegram_token_set"])


class TestSenders(unittest.TestCase):
    def test_telegram_payload(self):
        captured = {}

        class Resp:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self):
                return b'{"ok": true}'

        def fake_urlopen(req, timeout=None):
            captured["url"] = req.full_url
            captured["body"] = req.data
            return Resp()

        cfg = dict(alertmod.DEFAULTS, telegram_token="TOK", telegram_chat_id="42")
        with mock.patch("netwatch.alerts.urllib.request.urlopen", fake_urlopen):
            ok, err = alertmod._send_telegram(cfg, "hello")
        self.assertTrue(ok)
        self.assertIn("api.telegram.org/botTOK/sendMessage", captured["url"])
        self.assertIn(b'"chat_id": "42"', captured["body"])

    def test_telegram_unconfigured(self):
        ok, _err = alertmod._send_telegram(dict(alertmod.DEFAULTS), "x")
        self.assertFalse(ok)

    def test_email_via_smtp_stub(self):
        sent = {}

        class FakeSMTP:
            def __init__(self, host, port, timeout=None, context=None):
                sent["host"], sent["port"] = host, port

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def starttls(self, context=None):
                raise smtplib.SMTPException("no starttls")

            def login(self, user, password):
                sent["login"] = (user, password)

            def send_message(self, msg):
                sent["to"] = msg["To"]
                sent["subject"] = msg["Subject"]

        import smtplib
        cfg = dict(alertmod.DEFAULTS, smtp_host="smtp.example", smtp_port=25,
                   smtp_user="u@example", smtp_password="pw",
                   smtp_from="u@example", smtp_to="it@example")
        with mock.patch("netwatch.alerts.smtplib.SMTP", FakeSMTP):
            ok, err = alertmod._send_email(cfg, "Subj", "Body")
        self.assertTrue(ok, err)
        self.assertEqual(sent["to"], "it@example")
        self.assertEqual(sent["login"], ("u@example", "pw"))


class TestEmailTlsFallback(unittest.TestCase):
    """Port/SSL mismatch must not be fatal: try the right TLS mode, then fall back."""

    def _cfg(self, **kw):
        return dict(alertmod.DEFAULTS, smtp_host="smtp.example", smtp_to="it@example", **kw)

    @staticmethod
    def _plain_class(log, starttls_error=None, login_error=None):
        class FakeSMTP:
            def __init__(self, host, port, timeout=None, context=None):
                log.append("connect")

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def starttls(self, context=None):
                log.append("starttls")
                if starttls_error:
                    raise starttls_error

            def login(self, user, password):
                log.append("login")
                if login_error:
                    raise login_error

            def send_message(self, msg):
                log.append("send")
        return FakeSMTP

    def test_ssl_checkbox_on_587_uses_starttls_not_implicit(self):
        import ssl as sslmod
        log = []
        plain = self._plain_class(log)

        def forbidden_ssl(*a, **kw):
            raise AssertionError("implicit TLS must not be tried first on port 587")

        with mock.patch.object(alertmod.smtplib, "SMTP", plain), \
                mock.patch.object(alertmod.smtplib, "SMTP_SSL", forbidden_ssl):
            ok, err = alertmod._send_email(self._cfg(smtp_port=587, smtp_ssl=True), "S", "B")
        self.assertTrue(ok, err)
        self.assertEqual(log, ["connect", "starttls", "send"])

    def test_port465_wrong_version_falls_back_to_starttls(self):
        import ssl as sslmod
        log = []
        plain = self._plain_class(log)

        def bad_ssl(host, port, timeout=None, context=None):
            log.append("ssl-attempt")
            raise sslmod.SSLError("[SSL: WRONG_VERSION_NUMBER] wrong version number")

        with mock.patch.object(alertmod.smtplib, "SMTP", plain), \
                mock.patch.object(alertmod.smtplib, "SMTP_SSL", bad_ssl):
            ok, err = alertmod._send_email(self._cfg(smtp_port=465), "S", "B")
        self.assertTrue(ok, err)
        self.assertEqual(log[0], "ssl-attempt")
        self.assertIn("send", log)

    def test_starttls_ssl_error_falls_back_to_plain(self):
        import ssl as sslmod
        log = []
        plain = self._plain_class(
            log, starttls_error=sslmod.SSLError("[SSL: WRONG_VERSION_NUMBER] wrong version number"))
        cfg = self._cfg(smtp_port=587, smtp_user="u", smtp_password="p")
        with mock.patch.object(alertmod.smtplib, "SMTP", plain):
            ok, err = alertmod._send_email(cfg, "S", "B")
        self.assertTrue(ok, err)
        self.assertEqual(log.count("connect"), 2)  # fresh connection for plain attempt
        self.assertIn("send", log)

    def test_all_modes_fail_gives_port_hint(self):
        import ssl as sslmod
        wrong = sslmod.SSLError("[SSL: WRONG_VERSION_NUMBER] wrong version number")
        plain = self._plain_class([], starttls_error=wrong, login_error=wrong)

        def bad_ssl(host, port, timeout=None, context=None):
            raise wrong

        cfg = self._cfg(smtp_port=465, smtp_user="u", smtp_password="p")
        with mock.patch.object(alertmod.smtplib, "SMTP", plain), \
                mock.patch.object(alertmod.smtplib, "SMTP_SSL", bad_ssl):
            ok, err = alertmod._send_email(cfg, "S", "B")
        self.assertFalse(ok)
        self.assertIn("587", err)  # actionable hint about port/SSL mismatch


class TestIspTracker(unittest.TestCase):
    @staticmethod
    def _isp(name, health, gw="103.131.245.33", avg=1.0, loss=0.0):
        return {"name": name, "health": health, "gateway": gw, "running": True,
                "disabled": False, "default_active": health in ("active", "degraded"),
                "ping": {"avg_ms": avg, "loss_pct": loss, "error": ""}}

    def test_down_then_up_with_duration(self):
        tr = alertmod.IspEventTracker()
        s1 = {"ok": True, "isps": [self._isp("ether1-WAN", "active")]}
        self.assertEqual(tr.observe(s1, 1000.0), [])  # baseline
        s2 = {"ok": True, "isps": [self._isp("ether1-WAN", "down", avg=None, loss=100.0)]}
        ev = tr.observe(s2, 1060.0)
        self.assertEqual([e["kind"] for e in ev], ["isp_down"])
        self.assertIn("tidak menjawab ping", ev[0]["cause"])
        ev2 = tr.observe(s1, 1060.0 + 1800)
        self.assertEqual([e["kind"] for e in ev2], ["isp_up"])
        self.assertIn("30m", ev2[0]["detail"])

    def test_failover_and_degraded_recovered(self):
        tr = alertmod.IspEventTracker()
        tr.observe({"ok": True, "isps": [self._isp("ether1-WAN", "active"),
                                         self._isp("ether2-INDIHOME", "standby", gw="192.168.100.1")]}, 1000.0)
        ev = tr.observe({"ok": True, "isps": [self._isp("ether1-WAN", "standby"),
                                              self._isp("ether2-INDIHOME", "active", gw="192.168.100.1")]}, 1060.0)
        self.assertEqual([e["kind"] for e in ev], ["isp_failover"])
        ev2 = tr.observe({"ok": True, "isps": [self._isp("ether1-WAN", "standby"),
                                               self._isp("ether2-INDIHOME", "degraded", gw="192.168.100.1", avg=150.0, loss=25.0)]}, 1120.0)
        self.assertEqual([e["kind"] for e in ev2], ["isp_degraded"])
        ev3 = tr.observe({"ok": True, "isps": [self._isp("ether1-WAN", "standby"),
                                               self._isp("ether2-INDIHOME", "active", gw="192.168.100.1")]}, 1180.0)
        self.assertEqual([e["kind"] for e in ev3], ["isp_recovered"])


class TestMonitorRules(unittest.TestCase):
    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self._orig_cfg = alertmod.CONFIG_FILE
        alertmod.CONFIG_FILE = Path(self._tmpdir.name) / "alerts.json"
        alertmod.save_config(CFG)
        self.db = HistoryDB(os.path.join(self._tmpdir.name, "h.db"))
        self.store = Store(["10.99.0.0/24"])
        self.sender = FakeSender()
        self.monitor = alertmod.AlertsMonitor(self.store, self.db, sender=self.sender)
        # Never touch a real router from unit tests: stub ISP/inventory reads.
        self._router_patches = [
            mock.patch.object(alertmod._router, "isp_status",
                              lambda force=False: {"ok": False, "error": "test stub", "isps": []}),
            mock.patch.object(alertmod._router, "device_inventory",
                              lambda force=False: {"ok": False, "error": "test stub", "devices": []}),
        ]
        for p in self._router_patches:
            p.start()
            self.addCleanup(p.stop)

    def tearDown(self):
        self.db.close()
        alertmod.CONFIG_FILE = self._orig_cfg
        self._tmpdir.cleanup()

    def test_new_unknown_device_alerts_once(self):
        self.store.add_traffic("10.99.0.5", "up", 100, "8.8.8.8", 443, "TCP", "aa:bb:cc:dd:ee:05")
        self.store.add_traffic("10.99.0.6", "up", 100, "8.8.8.8", 443, "TCP", None)
        self.store.set_hostname("10.99.0.6", "known-pc")
        self.monitor.poll_once()
        kinds = [a["kind"] for a in self.db.list_alerts()]
        self.assertIn("new_device", kinds)
        ips = [a["ip"] for a in self.db.list_alerts() if a["kind"] == "new_device"]
        self.assertEqual(ips, ["10.99.0.5"])  # hostname-known device does not alert
        calls_after_first = len(self.sender.calls)
        self.monitor.poll_once()
        self.assertEqual(len(self.sender.calls), calls_after_first)  # no repeat

    def test_bandwidth_threshold_needs_two_polls(self):
        self.store.add_traffic("10.99.0.7", "down", 50_000, "8.8.8.8", 443, "TCP", None)
        self.store.set_hostname("10.99.0.7", "heavy-pc")
        self.monitor.poll_once()
        self.assertNotIn("bandwidth", [a["kind"] for a in self.db.list_alerts()])
        self.monitor.poll_once()
        self.assertIn("bandwidth", [a["kind"] for a in self.db.list_alerts()])

    def test_offline_alert(self):
        self.store.add_traffic("10.99.0.8", "up", 100, "8.8.8.8", 53, "UDP", None)
        self.store.set_hostname("10.99.0.8", "will-go-offline")
        self.monitor.poll_once()  # baseline: online
        self.store.devices["10.99.0.8"].last_seen = time.time() - 7200
        self.monitor.poll_once()
        self.assertIn("offline", [a["kind"] for a in self.db.list_alerts()])

    def test_forbidden_domain_alert(self):
        self.store.add_traffic("10.99.0.9", "up", 100, "8.8.8.8", 53, "UDP", None)
        self.store.set_hostname("10.99.0.9", "some-pc")
        self.store.add_domain("10.99.0.9", "slot-gacor88.com", "dns")
        self.monitor.poll_once()
        forb = [a for a in self.db.list_alerts() if a["kind"] == "forbidden"]
        self.assertEqual(len(forb), 1)
        self.assertIn("gambling", forb[0]["detail"])

    def test_isp_failover_alert(self):
        def isp_state(active_name):
            return {"ok": True, "isps": [
                {"name": "ether1-WAN", "default_active": active_name == "ether1-WAN", "gateway": "103.131.238.65"},
                {"name": "ether2-INDIHOME", "default_active": active_name == "ether2-INDIHOME", "gateway": "192.168.100.1"},
            ]}

        with mock.patch.object(alertmod._router, "isp_status",
                               side_effect=[isp_state("ether1-WAN"), isp_state("ether2-INDIHOME")]):
            self.monitor.poll_once()  # baseline
            self.monitor.poll_once()  # failover ether1 -> ether2
        fails = [a for a in self.db.list_alerts() if a["kind"] == "isp_failover"]
        self.assertEqual(len(fails), 1)
        self.assertIn("ether2-INDIHOME", fails[0]["detail"])

    def test_router_inventory_enriches_store(self):
        inv = {"ok": True, "devices": [{
            "ip": "10.99.0.20", "mac": "3c:07:54:11:22:33", "hostname": "inv-pc",
            "wifi": {"signal_strength": "-60dBm", "band": "2.4 GHz"},
            "router": {"arp_interface": "ether4-LAN"},
        }]}
        with mock.patch.object(alertmod._router, "device_inventory", lambda force=False: inv):
            self.monitor.poll_once()
        devs = {d["ip"]: d for d in self.store.list_devices()}
        self.assertIn("10.99.0.20", devs)
        self.assertEqual(devs["10.99.0.20"]["hostname"], "inv-pc")
        self.assertEqual(devs["10.99.0.20"]["wifi"]["band"], "2.4 GHz")

    def test_isp_down_up_events_logged_and_alerted(self):
        down = {"ok": True, "isps": [{"name": "ether1-WAN", "health": "down", "gateway": "103.131.245.33",
                                      "running": True, "disabled": False,
                                      "ping": {"avg_ms": None, "loss_pct": 100.0, "error": ""}}]}
        up = {"ok": True, "isps": [{"name": "ether1-WAN", "health": "active", "gateway": "103.131.245.33",
                                    "running": True, "disabled": False,
                                    "ping": {"avg_ms": 1.0, "loss_pct": 0.0, "error": ""}}]}
        with mock.patch.object(alertmod._router, "isp_status", side_effect=[down, up]):
            self.monitor.poll_once(now=2000.0)
            self.monitor.poll_once(now=2600.0)
        kinds = [e["kind"] for e in self.db.list_isp_events(limit=10, days=7, now=2600.0)]
        self.assertEqual(kinds, ["isp_up", "isp_down"])
        alert_kinds = [a["kind"] for a in self.db.list_alerts()]
        self.assertIn("isp_down", alert_kinds)
        self.assertIn("isp_up", alert_kinds)

    def test_disabled_alerts_still_log_nothing(self):
        alertmod.save_config({"enabled": False})
        self.store.add_traffic("10.99.0.10", "up", 100, "8.8.8.8", 443, "TCP", None)
        self.monitor.poll_once()
        self.assertEqual(self.db.list_alerts(), [])
        self.assertEqual(self.sender.calls, [])


class TestSendTestChannel(unittest.TestCase):
    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self._orig = alertmod.CONFIG_FILE
        alertmod.CONFIG_FILE = Path(self._tmpdir.name) / "alerts.json"  # empty saved config

    def tearDown(self):
        alertmod.CONFIG_FILE = self._orig
        self._tmpdir.cleanup()

    def test_email_test_works_with_empty_telegram(self):
        sent = {}

        def fake_email(cfg, title, body, alert=None):
            sent["cfg"] = cfg
            return True, ""

        def forbidden_telegram(cfg, text):
            raise AssertionError("telegram must not be touched by an email test")

        with mock.patch.object(alertmod, "_send_email", fake_email), \
                mock.patch.object(alertmod, "_send_telegram", forbidden_telegram):
            r = alertmod.send_test("email", {"smtp_host": "smtp.example",
                                             "smtp_to": "it@example"})
        self.assertTrue(r["ok"])
        self.assertEqual(list(r["results"].keys()), ["email"])
        self.assertEqual(sent["cfg"]["smtp_host"], "smtp.example")
        self.assertEqual(sent["cfg"]["smtp_to"], "it@example")

    def test_telegram_test_uses_overrides_without_saving(self):
        def fake_telegram(cfg, text):
            return cfg["telegram_token"] == "TOK" and cfg["telegram_chat_id"] == "42", ""

        with mock.patch.object(alertmod, "_send_telegram", fake_telegram), \
                mock.patch.object(alertmod, "_send_email",
                                  side_effect=AssertionError("email must not be touched")):
            r = alertmod.send_test("telegram", {"telegram_token": "TOK", "telegram_chat_id": "42"})
        self.assertTrue(r["ok"])
        self.assertEqual(list(r["results"].keys()), ["telegram"])
        # overrides are not persisted by a test
        self.assertEqual(alertmod.load_config()["telegram_token"], "")

    def test_all_channels_sends_both(self):
        with mock.patch.object(alertmod, "_send_email", lambda cfg, t, b, alert=None: (True, "")), \
                mock.patch.object(alertmod, "_send_telegram", lambda cfg, t: (False, "belum dikonfigurasi")):
            r = alertmod.send_test("all")
        self.assertEqual(set(r["results"]), {"email", "telegram"})
        self.assertTrue(r["ok"])  # email success counts even though telegram is empty


class TestEmailFormatting(unittest.TestCase):
    FIELDS = [("IP Address", "192.168.65.45"), ("MAC Address", "ee:7a:ac:b4:d5:8f"),
              ("Domain", "example.com")]

    def test_plain_layout(self):
        text = alertmod._alert_plain("[NETWATCH] Device baru tidak dikenal",
                                     "Perangkat baru terdeteksi.", self.FIELDS)
        self.assertIn("IP Address        : 192.168.65.45", text)
        self.assertIn("MAC Address       : ee:7a:ac:b4:d5:8f", text)
        self.assertIn("ASSYAREF.DEV", text)
        self.assertIn("http://127.0.0.1:8787", text)

    def test_html_layout_and_escaping(self):
        html = alertmod._alert_html("[NETWATCH] Test", "Ringkasan <b>berani</b>",
                                    [("Domain", "<script>alert(1)</script>")])
        self.assertIn("NETWATCH // ALERT", html)
        self.assertIn("ASSYAREF.DEV", html)
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("&lt;script&gt;", html)
        self.assertIn("<table", html)

    def test_from_alias_wraps_bare_address(self):
        cfg = dict(alertmod.DEFAULTS, smtp_from="NETWATCH@zimbra.cloudmatika.com")
        self.assertEqual(alertmod._from_header(cfg),
                         "NETWATCH-DURI <NETWATCH@zimbra.cloudmatika.com>")
        cfg2 = dict(alertmod.DEFAULTS, smtp_from="Custom Name <x@example.com>")
        self.assertEqual(alertmod._from_header(cfg2), "Custom Name <x@example.com>")
        cfg3 = dict(alertmod.DEFAULTS, smtp_user="netwatch@zimbra.cloudmatika.com")
        self.assertEqual(alertmod._from_header(cfg3),
                         "NETWATCH-DURI <netwatch@zimbra.cloudmatika.com>")

    def test_send_email_is_multipart_with_alias(self):
        captured = {}

        class FakeSMTP:
            def __init__(self, host, port, timeout=None, context=None):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def starttls(self, context=None):
                pass

            def send_message(self, msg):
                captured["msg"] = msg

        cfg = dict(alertmod.DEFAULTS, smtp_host="smtp.example", smtp_port=25,
                   smtp_from="NETWATCH@zimbra.cloudmatika.com", smtp_to="it@example")
        alert = {"summary": "Perangkat baru terdeteksi.", "fields": self.FIELDS}
        with mock.patch("netwatch.alerts.smtplib.SMTP", FakeSMTP):
            ok, err = alertmod._send_email(cfg, "[NETWATCH] Device baru", "body", alert)
        self.assertTrue(ok, err)
        msg = captured["msg"]
        self.assertEqual(msg["From"], "NETWATCH-DURI <NETWATCH@zimbra.cloudmatika.com>")
        self.assertTrue(msg.is_multipart())
        parts = {p.get_content_type(): p.get_payload(decode=True).decode() for p in msg.walk()
                 if p.get_content_maintype() != "multipart"}
        self.assertIn("192.168.65.45", parts["text/plain"])
        self.assertIn("ASSYAREF.DEV", parts["text/plain"])
        self.assertIn("example.com", parts["text/html"])
        self.assertIn("ASSYAREF.DEV", parts["text/html"])


if __name__ == "__main__":
    unittest.main()
