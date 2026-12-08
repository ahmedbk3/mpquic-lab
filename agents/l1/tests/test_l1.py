"""Tests of the L1 agent. No Mininet, no model file, no ZeroMQ needed.

    python3 -m unittest agents.l1.tests.test_l1 -v
"""
import json
import math
import os
import unittest

import numpy as np
import pandas as pd
from jsonschema import Draft7Validator

from agents.l1 import config
from agents.l1.l1_agent import L1Agent
from agents.l1.messages import MessageBuilder
from agents.l1.risk import PathRisk, confidence, path_probability

SCHEMA = Draft7Validator(json.load(open(config.SCHEMA_PATH)))
ANNEX_B = os.path.join(config.REPO_ROOT, "agents", "l2", "tests", "annex_b_examples.json")


def valid(message):
    return not list(SCHEMA.iter_errors(message))


class FakeModel:
    """Scores a flow 1.0 if its 'is_attack' column is 1 (stands in for the Random Forest)."""
    def score(self, flows):
        return flows["is_attack"].to_numpy(dtype=float)


def make_flows(n_benign, n_attack, proto=17):
    rows = []
    for i in range(n_benign + n_attack):
        attack = i >= n_benign
        row = {f: 1.0 for f in config.FEATURES}
        row.update({"Total Length of Fwd Packets": 500.0, "Total Length of Bwd Packets": 500.0,
                    "Total Fwd Packets": 10, "Total Backward Packets": 10,
                    "Protocol": proto, "is_attack": int(attack)})
        rows.append(row)
    return pd.DataFrame(rows)


class FakeSource:
    def __init__(self):
        self.attack = {}          # path_id -> True while under attack

    def read_all(self, path_ids, elapsed_s, period_s):
        return {pid: make_flows(100, 50 if self.attack.get(pid) else 0) for pid in path_ids}


class TestPathProbability(unittest.TestCase):
    def setUp(self):
        self.s = config.Settings()

    def test_no_flows(self):
        p, flagged = path_probability([], [], self.s)
        self.assertEqual(p, 0.0)
        self.assertEqual(len(flagged), 0)

    def test_saturation(self):
        # 10 % flagged flows with equal bytes -> 0.1 / 0.2 = 0.5
        p, _ = path_probability([1] * 10 + [0] * 90, [100] * 100, self.s)
        self.assertAlmostEqual(p, 0.5, places=2)
        p, _ = path_probability([1] * 30 + [0] * 70, [100] * 100, self.s)
        self.assertEqual(p, 1.0)

    def test_flood_seen_by_bytes(self):
        # 1 flagged flow out of 100 (1 %) but carrying 90 % of the bytes
        p, _ = path_probability([1] + [0] * 99, [9000] + [10] * 99, self.s)
        self.assertEqual(p, 1.0)

    def test_scan_seen_by_flow_count(self):
        # many tiny flagged flows: few bytes, but 50 % of the flows
        p, _ = path_probability([1] * 50 + [0] * 50, [1] * 50 + [10000] * 50, self.s)
        self.assertEqual(p, 1.0)

    def test_confidence(self):
        self.assertEqual(confidence(1.0, 0, self.s), 0.0)
        self.assertEqual(confidence(1.0, 100, self.s), 1.0)
        self.assertEqual(confidence(0.5, 100, self.s), 0.0)
        self.assertAlmostEqual(confidence(0.0, 10, self.s), 0.5)


class TestPathRisk(unittest.TestCase):
    def test_formula_and_decay(self):
        s = config.Settings()
        path = PathRisk(0, s)
        path.update(1.0, 500)                      # first window: dt = period = 0.5 s
        self.assertAlmostEqual(path.risk, 1 - math.exp(-0.25), places=6)
        path.update(1.0, 1000)                     # 1 s of attack in total
        self.assertAlmostEqual(path.risk, 1 - math.exp(-0.5), places=6)

    def test_strong_attack_then_recovery(self):
        path = PathRisk(0)
        t = 0
        levels = []
        for _ in range(30):                        # 15 s of attack
            t += 500
            path.update(1.0, t)
            levels.append(path.level_name)
        self.assertEqual(levels[0], "keep")        # 0.5 s: risk 0.22
        self.assertEqual(levels[1], "degrade")     # 1.0 s: risk 0.39
        self.assertEqual(path.level_name, "abandon")
        self.assertEqual(path.decision, "remove")
        for _ in range(30):                        # 15 s normal
            t += 500
            path.update(0.0, t)
        self.assertEqual(path.level_name, "keep")
        self.assertEqual(path.decision, "normal")

    def test_isolated_alert_never_removes_path(self):
        path = PathRisk(0)
        path.update(1.0, 500)
        path.update(1.0, 1000)                     # 1 s burst
        worst = path.level_name
        for i in range(10):
            path.update(0.0, 1500 + 500 * i)
        self.assertEqual(worst, "degrade")
        self.assertEqual(path.level_name, "keep")

    def test_hysteresis_no_oscillation(self):
        path = PathRisk(0)
        path.risk, path.level, path.last_ms = 0.31, 1, 0     # just entered degrade
        changes, last = 0, path.level
        for i in range(40):                                   # p_attack hovering near 0.3
            path.update(0.28 if i % 2 else 0.32, 500 * (i + 1))
            changes += path.level != last
            last = path.level
        self.assertEqual(changes, 0)

    def test_severity_matches_annex_b(self):
        path = PathRisk(1)
        path.risk, path.level = 0.62, 2                       # annex B: risk 0.62
        self.assertEqual(path.severity, "high")
        self.assertEqual(path.decision, "degrade")


class TestMessages(unittest.TestCase):
    def setUp(self):
        self.builder = MessageBuilder()

    def test_risk_message_valid(self):
        m = self.builder.risk(1, 0.62, 0.81, "high", "degrade", 1763472031250,
                              extra={"p_attack": 1.0, "attack_family": "flood_udp"})
        self.assertTrue(valid(m))
        self.assertEqual(m["msg_id"], "L1-000001")
        self.assertEqual(m["ttl_ms"], 1500)

    def test_same_shape_as_annex_b(self):
        with open(ANNEX_B) as f:
            examples = json.load(f)
        annex = next(e for e in examples if e["msg_type"] == "RISK")
        mine = self.builder.risk(1, 0.62, 0.81, "high", "degrade", annex["timestamp"])
        self.assertEqual(set(mine), set(annex))
        self.assertTrue(set(annex["payload"]).issubset(mine["payload"]))

    def test_event_valid(self):
        risk = self.builder.risk(1, 0.7, 0.9, "high", "degrade", 1)
        ev = self.builder.risk_high_event(1, risk["payload"],
                                          {"rtt": 41.3, "loss": 4.0, "bandwidth": 6.2}, 2)
        self.assertTrue(valid(ev))
        ev = self.builder.risk_high_event(1, risk["payload"], None, 3)
        self.assertTrue(valid(ev))

    def test_invalid_is_refused(self):
        from agents.l1.messages import ValidationError
        with self.assertRaises(ValidationError):
            self.builder.risk(1, 1.7, 0.5, "high", "degrade", 1)


class TestAgent(unittest.TestCase):
    def run_agent(self, seconds, source, agent=None, start=0):
        agent = agent or L1Agent(source, FakeModel())
        out = []
        for i in range(int(seconds / agent.settings.period_s)):
            t = start + (i + 1) * 500
            out += agent.tick(t, t / 1000)
        return agent, out

    def test_normal_traffic(self):
        agent, msgs = self.run_agent(10, FakeSource())
        self.assertTrue(all(valid(m) for m in msgs))
        self.assertTrue(all(m["msg_type"] == "RISK" for m in msgs))
        self.assertTrue(all(m["payload"]["decision"] == "normal" for m in msgs))
        self.assertEqual(len(msgs), 2 * 20)        # 2 paths x 20 periods

    def test_attack_on_one_path(self):
        source = FakeSource()
        source.attack[1] = True
        agent, msgs = self.run_agent(10, source)
        self.assertTrue(all(valid(m) for m in msgs))
        last = {m["payload"]["path_id"]: m for m in msgs if m["msg_type"] == "RISK"}
        self.assertEqual(last[1]["payload"]["decision"], "remove")
        self.assertEqual(last[1]["payload"]["attack_family"], "flood_udp")
        self.assertEqual(last[0]["payload"]["decision"], "normal")
        events = [m for m in msgs if m["msg_type"] == "EVENT"]
        self.assertEqual(len(events), 1)           # risk_high only once
        self.assertEqual(events[0]["payload"]["path_id"], 1)

    def test_event_carries_l2_path_state(self):
        source = FakeSource()
        source.attack[1] = True
        agent = L1Agent(source, FakeModel())
        agent.handle_path_state({"msg_type": "PATH_STATE",
                                 "payload": {"path_id": 1, "rtt": 41.3, "loss": 4.0,
                                             "bandwidth": 6.2}})
        _, msgs = self.run_agent(5, source, agent)
        ev = next(m for m in msgs if m["msg_type"] == "EVENT")
        self.assertEqual(ev["payload"]["context"]["path_state"]["rtt"], 41.3)

    def test_l2_understands_our_risk(self):
        """L2 suppresses path_degraded when the last RISK of a path has severity high."""
        from agents.l2.l2_agent import L2Agent
        from agents.l2.sources import SimulatedSource
        source = FakeSource()
        source.attack[1] = True
        _, msgs = self.run_agent(5, source)
        l2 = L2Agent(SimulatedSource())
        for m in msgs:
            l2.handle_risk(m)
        now = msgs[-1]["timestamp"]
        self.assertTrue(l2.risk_is_high(1, now))
        self.assertFalse(l2.risk_is_high(0, now))


class TestDatasetReplaySource(unittest.TestCase):
    """Replay of flows recorded in the Mininet lab (build_dataset.py flows.csv)."""

    def setUp(self):
        import tempfile
        rows = []
        # 10 s of recording: 1 flow per 0.1 s per path, path 1 attacked from 4 s to 6 s
        for i in range(100):
            t = 1_000.0 + i * 0.1
            for pid in (0, 1):
                attack = pid == 1 and 4.0 <= i * 0.1 < 6.0
                row = {f: 1.0 for f in config.FEATURES}
                row.update({"run_id": "r1", "path_id": pid, "timestamp": t, "Protocol": 17,
                            "Label": "DoS-UDP" if attack else "BENIGN",
                            "family": "dos" if attack else "benign", "is_attack": int(attack)})
                rows.append(row)
        self.tmp = tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False)
        pd.DataFrame(rows).to_csv(self.tmp.name, index=False)
        self.tmp.close()

    def tearDown(self):
        os.unlink(self.tmp.name)

    def test_windows_follow_recording_time_and_truth(self):
        from agents.l1.sources import DatasetReplaySource
        src = DatasetReplaySource(self.tmp.name)
        w = src.read_all([0, 1], 1.0, 0.5)          # recording 0.5 s .. 1.0 s
        self.assertEqual(len(w[0]), 5)
        self.assertEqual(w[1].attrs["ground_truth"], "benign")
        w = src.read_all([0, 1], 5.0, 0.5)          # 4.5 s .. 5.0 s: attack on path 1
        self.assertEqual(w[1].attrs["ground_truth"], "dos")
        self.assertEqual(w[0].attrs["ground_truth"], "benign")
        self.assertEqual(int(w[1]["is_attack"].sum()), 5)

    def test_speed_and_loop(self):
        from agents.l1.sources import DatasetReplaySource
        src = DatasetReplaySource(self.tmp.name, speed=2.0)
        self.assertEqual(len(src.read_all([0], 1.0, 0.5)[0]), 10)   # 1 s of recording
        total = sum(len(src.read_all([0], 0.5 * k, 0.5)[0]) for k in range(1, 23))
        self.assertGreaterEqual(total, 100)                         # wrapped around

    def test_agent_reports_source_and_ground_truth(self):
        from agents.l1.sources import DatasetReplaySource
        agent = L1Agent(DatasetReplaySource(self.tmp.name), FakeModel())
        messages = agent.tick(T0_MS, 5.0)
        risks = {m["payload"]["path_id"]: m["payload"] for m in messages if m["msg_type"] == "RISK"}
        self.assertEqual(risks[0]["source"], "dataset")
        self.assertEqual(risks[1]["ground_truth"], "dos")
        self.assertEqual(risks[1]["p_attack"], 1.0)
        for m in messages:
            self.assertTrue(valid(m))

    def test_rejects_a_file_without_features(self):
        from agents.l1.sources import DatasetReplaySource
        pd.DataFrame({"timestamp": [1.0], "path_id": [0]}).to_csv(self.tmp.name, index=False)
        with self.assertRaises(ValueError):
            DatasetReplaySource(self.tmp.name)


T0_MS = 1_763_472_031_000


if __name__ == "__main__":
    unittest.main()
