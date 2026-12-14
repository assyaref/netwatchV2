"""HTTP layer for /api/speedtest: in-process server, fake router + fake hooks.

No real router, no real network, no real history DB: the manager's on_result
records into a temp HistoryDB and router.isp_status is stubbed.
"""
import http.client
import json
import os
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from http.server import ThreadingHTTPServer
from types import SimpleNamespace

from netwatch import history as history_mod
from netwatch import server as server_mod
from netwatch import speedtest
from netwatch.history import HistoryDB
from netwatch.server import Auth, make_handler
from netwatch.store import Store
from tests.test_speedtest import _fake_worker, _fast_config, _hooks

FAKE_ISP = {"ok": True, "isps": [
    {"name": "ether1-WAN", "kind": "wan", "gateway": "103.131.245.33",
     "default_active": True, "health": "active"},
    {"name": "ether2-INDIHOME", "kind": "wan", "gateway": "192.168.100.1",
     "default_active": False, "health": "standby"},
]}


class _FakeConfig(dict):
    def __init__(self):
        super().__init__(mode="demo", iface="", subnets=["192.168.1.0/24"], user="admin")
        self.data = {}
        self.has_password = True


class TestSpeedtestApi(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp.name, "h.db")
        self._old_db_path = history_mod.DB_PATH
        history_mod.DB_PATH = self.db_path
        self.hist = HistoryDB(self.db_path)
        # make_handler opens its own HistoryDB() on the patched path; track
        # every connection so teardown can close them (Windows file locking).
        self._opened = [self.hist]
        self._old_hist_cls = server_mod.HistoryDB

        def _tracking(path=None):
            db = self._old_hist_cls(path or self.db_path)
            self._opened.append(db)
            return db

        server_mod.HistoryDB = _tracking

        self._old_isp = server_mod.router.isp_status
        server_mod.router.isp_status = lambda force=False: FAKE_ISP

        mgr = speedtest.SpeedTestManager(on_result=self.hist.record_speedtest,
                                         config=_fast_config(), hooks=_hooks())
        self._old_get_manager = server_mod.speedtest.get_manager
        server_mod.speedtest.get_manager = lambda: mgr
        self.mgr = mgr

        config = _FakeConfig()
        auth = Auth(config)
        self.token = auth._new_session()
        engine = SimpleNamespace(meta=lambda: {}, active={}, error=None)
        handler = make_handler(Store(["192.168.1.0/24"]), auth, engine, config)

        class _Srv(ThreadingHTTPServer):
            allow_reuse_address = False
            daemon_threads = True

        self.srv = _Srv(("127.0.0.1", 0), handler)
        self.port = self.srv.server_address[1]
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        server_mod.router.isp_status = self._old_isp
        server_mod.speedtest.get_manager = self._old_get_manager
        server_mod.HistoryDB = self._old_hist_cls
        history_mod.DB_PATH = self._old_db_path
        for db in self._opened:
            try:
                db.close()
            except Exception:
                pass
        self.tmp.cleanup()

    def _req(self, method, path, body=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        headers = {"Cookie": f"nw_session={self.token}", "Content-Type": "application/json"}
        conn.request(method, path, json.dumps(body) if body is not None else None, headers)
        resp = conn.getresponse()
        data = json.loads(resp.read() or b"{}")
        conn.close()
        return resp.status, data

    def test_get_view_and_standby_rejected(self):
        code, view = self._req("GET", "/api/speedtest")
        self.assertEqual(code, 200)
        self.assertEqual(view["state"], "idle")
        self.assertEqual(view["active_interface"], "ether1-WAN")
        self.assertEqual(view["latest"], {})

        code, body = self._req("POST", "/api/speedtest", {"interface": "ether2-INDIHOME"})
        self.assertEqual(code, 400)
        self.assertIn("standby", body["error"])

        code, body = self._req("POST", "/api/speedtest", {"interface": "ether9-NOPE"})
        self.assertEqual(code, 400)

    def test_run_test_busy_then_done_and_persisted(self):
        code, body = self._req("POST", "/api/speedtest", {"interface": "ether1-WAN"})
        self.assertEqual(code, 200)
        self.assertTrue(body["ok"])

        code, _ = self._req("POST", "/api/speedtest", {"interface": "ether1-WAN"})
        self.assertEqual(code, 409)

        deadline = time.time() + 15
        view = {}
        while time.time() < deadline:
            _, view = self._req("GET", "/api/speedtest")
            if view["state"] == "done":
                break
            time.sleep(0.2)
        self.assertEqual(view["state"], "done")
        self.assertEqual(view["result"]["interface"], "ether1-WAN")
        self.assertGreater(view["result"]["download_bps"], 0)
        self.assertIn("ether1-WAN", view["latest"])
        self.assertGreater(view["latest"]["ether1-WAN"]["upload_bps"], 0)

    def test_cancel(self):
        code, _ = self._req("POST", "/api/speedtest", {})
        self.assertEqual(code, 200)
        code, body = self._req("POST", "/api/speedtest", {"cancel": True})
        self.assertEqual(code, 200)
        self.assertTrue(body["cancelled"])
        self.mgr._thread.join(timeout=15)


if __name__ == "__main__":
    unittest.main()
