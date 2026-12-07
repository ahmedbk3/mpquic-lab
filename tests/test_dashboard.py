"""Tests for tools/dashboard.py (StateStore + HTTP server).

Run from the repository root:
    python3 -m unittest tests.test_dashboard -v
"""
import json
import socket
import threading
import time
import unittest
import urllib.request

from tools.dashboard import StateStore, run_dashboard

T0 = 1_763_472_031_000


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class TestDashboard(unittest.TestCase):
    def test_state_store_ingests_all_agent_messages(self):
        store = StateStore()
        store.ingest({
            "msg_type": "PATH_STATE", "timestamp": T0,
            "payload": {"path_id": 0, "rtt": 12.0, "jitter": 1.0, "loss": 0.3,
                        "bandwidth": 84.0, "confidence": 0.9, "available": True},
        }, now_ms=T0)
        store.ingest({
            "msg_type": "RISK", "timestamp": T0,
            "payload": {"path_id": 1, "risk": 0.62, "confidence": 0.85,
                        "severity": "high", "decision": "degrade"},
        }, now_ms=T0)
        store.ingest({
            "msg_type": "ADMISSIBLE_PATHS", "timestamp": T0,
            "payload": {"path_id": 0, "links": ["h1-sA", "sA-h2"], "cost": 0.2, "decision": "prefer"},
        }, now_ms=T0)
        store.ingest({
            "msg_type": "PROPOSAL", "msg_id": "L3-000001", "timestamp": T0,
            "payload": {"split": {"0": 70, "1": 30}, "actions": {"0": "prefer", "1": "degrade"},
                        "params_version": 1},
        }, now_ms=T0)
        store.ingest({
            "msg_type": "VERDICT", "msg_id": "L5-000001", "in_reply_to": "L3-000001", "timestamp": T0,
            "payload": {"status": "corrected", "split": {"0": 80, "1": 20},
                        "violated_rules": ["security"]},
        }, now_ms=T0)
        store.ingest({
            "msg_type": "EXEC_REPORT", "msg_id": "L6-000001", "in_reply_to": "L5-000001", "timestamp": T0,
            "payload": {"success": True, "installed_rules": ["sA-0x0001", "sB-0x0001"]},
        }, now_ms=T0)

        snap = store.snapshot()
        self.assertEqual(snap["msg_count"], 6)
        self.assertEqual(snap["last_verdict"]["split"], {"0": 80, "1": 20})
        self.assertEqual(snap["last_exec"]["installed_rules"], ["sA-0x0001", "sB-0x0001"])
        self.assertEqual(len(snap["history"]), 1)
        self.assertGreaterEqual(len(snap["events"]), 2)

    def test_http_endpoints_serve_html_and_json(self):
        port = free_port()
        stop = threading.Event()
        t = threading.Thread(
            target=run_dashboard,
            kwargs={"host": "127.0.0.1", "port": port, "use_bus": False, "stop_event": stop},
            daemon=True,
        )
        t.start()
        time.sleep(0.2)
        try:
            with urllib.request.urlopen("http://127.0.0.1:%d/" % port, timeout=2) as resp:
                self.assertEqual(resp.status, 200)
                html = resp.read().decode("utf-8")
                self.assertIn("MPQUIC Risk-Aware Multi-Agent SDN Routing", html)
            with urllib.request.urlopen("http://127.0.0.1:%d/api/state" % port, timeout=2) as resp:
                self.assertEqual(resp.status, 200)
                data = json.loads(resp.read().decode("utf-8"))
                self.assertIn("path_states", data)
        finally:
            stop.set()
            t.join(2)


if __name__ == "__main__":
    unittest.main()
