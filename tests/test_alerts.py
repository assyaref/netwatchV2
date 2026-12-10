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

    def test_disabled_alerts_still_log_nothing(self):
        alertmod.save_config({"enabled": False})
        self.store.add_traffic("10.99.0.10", "up", 100, "8.8.8.8", 443, "TCP", None)
        self.monitor.poll_once()
        self.assertEqual(self.db.list_alerts(), [])
        self.assertEqual(self.sender.calls, [])


if __name__ == "__main__":
    unittest.main()
