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

    def test_l1_panel_state(self):
        store = StateStore()

        def risk(pid, value, decision, truth, ts, **extra):
            payload = {"path_id": pid, "risk": value, "confidence": 0.9, "severity": "low",
                       "decision": decision, "p_attack": 0.0, "attack_family": "benign",
                       "flows": 40, "single_flows": 0, "level": "keep", "source": "dataset",
                       "ground_truth": truth}
            payload.update(extra)
            store.ingest({"msg_type": "RISK", "sender": "L1", "timestamp": ts,
                          "payload": payload}, now_ms=ts)

        risk(0, 0.05, "normal", "benign", T0)                                 # TN
        risk(1, 0.70, "degrade", "dos", T0, level="standby",
             attack_family="flood_udp", severity="high")                       # TP
        risk(0, 0.40, "degrade", "benign", T0 + 500)                           # FP
        risk(1, 0.10, "normal", "dos", T0 + 500)                               # FN
        store.ingest({"msg_type": "EVENT", "sender": "L1", "timestamp": T0,
                      "payload": {"path_id": 1, "event": "risk_high", "severity": "high",
                                  "context": {"risk": {"risk": 0.7, "confidence": 0.9}}}},
                     now_ms=T0)

        snap = store.snapshot(now_ms=T0 + 1000)
        self.assertEqual(snap["l1"]["mode"], "dataset")
        self.assertEqual(snap["risks"]["1"]["attack_family"], "benign")   # last one wins
        self.assertEqual(len(snap["l1"]["history"]), 2)                    # one row per tick
        self.assertEqual(snap["l1"]["history"][0]["r1"], 0.70)
        self.assertTrue(snap["l1"]["history"][0]["atk1"])
        self.assertEqual(snap["l1"]["confusion"]["0"], {"tp": 0, "fp": 1, "fn": 0, "tn": 1})
        self.assertEqual(snap["l1"]["confusion"]["1"], {"tp": 1, "fp": 0, "fn": 1, "tn": 0})
        self.assertEqual(snap["l1"]["risk_high_events"], 1)
        self.assertIn("risk=0.70", snap["events"][0]["summary"])
        self.assertEqual(snap["agents"]["L1"]["count"], 5)
        self.assertEqual(snap["agents"]["L1"]["age_ms"], 1000)

    def test_path_history_and_verdict_counts(self):
        store = StateStore()
        for k, ts in enumerate((T0, T0 + 500)):
            for pid, rtt in ((0, 10.0 + k), (1, 16.0 + k)):
                store.ingest({"msg_type": "PATH_STATE", "sender": "L2", "timestamp": ts,
                              "payload": {"path_id": pid, "rtt": rtt, "loss": 0.1, "bandwidth": 95,
                                          "jitter": 0.4, "confidence": 0.9, "available": True}},
                             now_ms=ts)
        for status in ("approved", "approved", "corrected"):
            store.ingest({"msg_type": "VERDICT", "sender": "L5", "timestamp": T0,
                          "payload": {"status": status, "split": {"0": 80, "1": 20},
                                      "violated_rules": []}}, now_ms=T0)
        snap = store.snapshot()
        self.assertEqual(len(snap["path_history"]), 2)               # one row per L2 tick
        self.assertEqual(snap["path_history"][1]["rtt1"], 17.0)
        self.assertEqual(snap["verdict_counts"], {"approved": 2, "corrected": 1})

    def test_fake_l1_is_recognised(self):
        store = StateStore()
        store.ingest({"msg_type": "RISK", "sender": "L1", "timestamp": T0,
                      "payload": {"path_id": 1, "risk": 0.62, "confidence": 0.85,
                                  "severity": "high", "decision": "degrade", "source": "fake"}},
                     now_ms=T0)
        snap = store.snapshot()
        self.assertEqual(snap["l1"]["mode"], "fake")
        self.assertEqual(snap["l1"]["confusion"], {})          # no truth -> no stats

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
                self.assertIn("L1 Security Agent", html)
                for tab in ("overview", "security", "routing", "paths", "events"):
                    self.assertIn('id="tab-%s"' % tab, html)
            with urllib.request.urlopen("http://127.0.0.1:%d/api/state" % port, timeout=2) as resp:
                self.assertEqual(resp.status, 200)
                data = json.loads(resp.read().decode("utf-8"))
                self.assertIn("path_states", data)
                self.assertIn("l1", data)
                self.assertIn("agents", data)
        finally:
            stop.set()
            t.join(2)


if __name__ == "__main__":
    unittest.main()
