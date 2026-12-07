"""Tests for the L4 agent (admissible paths and graph logic).

Run from the repository root:
    python3 -m unittest agents.l4.tests.test_l4 -v
"""
import contextlib
import io
import json
import os
import unittest

from agents.l4 import config
from agents.l4.config import LinkSpec
from agents.l4.graph import L4State, apply_port_status, process_message, recompute
from agents.l4.l4_agent import L4Agent, run_demo
from agents.l4.messages import MessageBuilder

T0 = 1_763_472_031_000


def make_path_state(pid, available=True, rtt=12.0, loss=0.2, bw=50.0, ts=T0, seq=1):
    return {
        "schema_version": "1.0",
        "msg_type": "PATH_STATE",
        "msg_id": "L2-%06d" % seq,
        "sender": "L2",
        "timestamp": ts,
        "ttl_ms": 1500,
        "in_reply_to": None,
        "payload": {
            "path_id": pid, "rtt": rtt, "loss": loss, "bandwidth": bw,
            "risk": None, "confidence": 0.9, "severity": None, "decision": None,
            "jitter": 1.0, "available": available,
        },
    }


def make_risk(pid, risk=0.1, severity="low", ts=T0, seq=1):
    return {
        "schema_version": "1.0",
        "msg_type": "RISK",
        "msg_id": "L1-%06d" % seq,
        "sender": "L1",
        "timestamp": ts,
        "ttl_ms": 1500,
        "in_reply_to": None,
        "payload": {
            "path_id": pid, "rtt": None, "loss": None, "bandwidth": None,
            "risk": risk, "confidence": 0.85, "severity": severity,
            "decision": "remove" if risk >= 0.8 else ("degrade" if severity == "high" else "normal"),
        },
    }


def make_event(event_name, path_id=None, ts=T0, seq=1):
    return {
        "schema_version": "1.0",
        "msg_type": "EVENT",
        "msg_id": "L2-%06d" % seq,
        "sender": "L2",
        "timestamp": ts,
        "ttl_ms": None,
        "in_reply_to": None,
        "payload": {
            "path_id": path_id, "rtt": None, "loss": None, "bandwidth": None,
            "risk": None, "confidence": None, "severity": "high", "decision": None,
            "event": event_name, "context": {},
        },
    }


class TestL4Graph(unittest.TestCase):
    def test_two_disjoint_paths_both_admissible(self):
        settings = config.Settings()
        state = L4State.from_settings(settings)
        res = recompute(state, settings, now_ms=T0, trigger="startup")
        self.assertTrue(res.recomputed)
        pids = [p.path_id for p in res.next_state.admissible]
        self.assertEqual(sorted(pids), [0, 1])
        self.assertEqual(res.next_state.excluded, {})

    def test_failed_link_excluded(self):
        settings = config.Settings()
        state = L4State.from_settings(settings)
        res = apply_port_status(state, "h1-sB", up=False, settings=settings, now_ms=T0)
        self.assertTrue(res.recomputed)
        self.assertTrue(res.topology_changed)
        self.assertEqual([p.path_id for p in res.next_state.admissible], [0])
        self.assertIn(1, res.next_state.excluded)

    def test_risk_above_exclusion_threshold_excluded(self):
        settings = config.Settings(risk_exclusion_threshold=0.80)
        state = L4State.from_settings(settings)
        res = process_message(state, make_risk(1, risk=0.85, severity="high", ts=T0), settings, now_ms=T0 + 10)
        self.assertTrue(res.recomputed)
        self.assertEqual([p.path_id for p in res.next_state.admissible], [0])
        self.assertIn("risk_above_threshold", res.next_state.excluded[1])

    def test_no_disjoint_path_keeps_shared_ones_and_logs(self):
        # Topology where both paths from h1 to h2 share link h1-s0
        shared_links = (
            LinkSpec(name="h1-s0", u="h1", v="s0", path_id=None, shaped=False),
            LinkSpec(name="s0-sA", u="s0", v="sA", path_id=0, shaped=True),
            LinkSpec(name="sA-h2", u="sA", v="h2", path_id=0, shaped=False),
            LinkSpec(name="s0-sB", u="s0", v="sB", path_id=1, shaped=True),
            LinkSpec(name="sB-h2", u="sB", v="h2", path_id=1, shaped=False),
        )
        routes = {0: ("h1-s0", "s0-sA", "sA-h2"), 1: ("h1-s0", "s0-sB", "sB-h2")}
        settings = config.Settings()
        state = L4State(links=shared_links, path_routes=routes)
        with self.assertLogs("L4", level="WARNING") as cm:
            res = recompute(state, settings, now_ms=T0)
        self.assertEqual(len(res.next_state.admissible), 2)
        self.assertTrue(any("loss of independence" in line for line in cm.output))

    def test_empty_result_when_nothing_is_admissible(self):
        settings = config.Settings()
        state = L4State.from_settings(settings)
        r1 = apply_port_status(state, "h1-sA", up=False, settings=settings, now_ms=T0)
        r2 = apply_port_status(r1.next_state, "h1-sB", up=False, settings=settings, now_ms=T0 + 10)
        self.assertEqual(r2.next_state.admissible, ())
        agent = L4Agent(settings)
        agent.state = r2.next_state
        msgs = agent._build_admissible_messages(T0 + 20)
        self.assertEqual(len(msgs), 1)
        self.assertIsNone(msgs[0]["payload"]["path_id"])
        self.assertEqual(msgs[0]["payload"]["links"], [])

    def test_no_recompute_without_an_event(self):
        settings = config.Settings()
        agent = L4Agent(settings)
        startup_msgs = agent.startup(T0)
        self.assertEqual(len(startup_msgs), 2)
        v_initial = agent.state.graph_version

        # Normal PATH_STATE and low RISK do NOT trigger recompute
        out1 = agent.handle_message(make_path_state(0, available=True, ts=T0 + 50), now_ms=T0 + 60)
        out2 = agent.handle_message(make_risk(1, risk=0.1, severity="low", ts=T0 + 70), now_ms=T0 + 80)
        self.assertEqual(out1, [])
        self.assertEqual(out2, [])
        self.assertEqual(agent.state.graph_version, v_initial)

        # EVENT path_degraded DOES trigger recompute
        out3 = agent.handle_message(make_event("path_degraded", path_id=1, ts=T0 + 90), now_ms=T0 + 100)
        self.assertEqual(len(out3), 2)
        self.assertEqual(agent.state.graph_version, v_initial + 1)

    def test_republish_without_recomputing_and_schema_validation(self):
        settings = config.Settings(republish_period_s=3.0)
        agent = L4Agent(settings)
        agent.startup(T0)
        v = agent.state.graph_version

        self.assertEqual(agent.maybe_republish(T0 + 1000), [])
        repub = agent.maybe_republish(T0 + 3000)
        self.assertEqual(len(repub), 2)
        self.assertEqual(agent.state.graph_version, v)

        validator = MessageBuilder(settings).validator
        for m in repub:
            validator.validate(m)

    def test_annex_b3_shape_and_demo(self):
        annex_path = os.path.join(
            os.path.dirname(__file__), "..", "..", "l2", "tests", "annex_b_examples.json"
        )
        with open(annex_path, encoding="utf-8") as f:
            b3 = next(m for m in json.load(f) if m["msg_type"] == "ADMISSIBLE_PATHS")
        ours = MessageBuilder().admissible_path(1, ["h1-sB", "sB-h2"], 0.47, "degrade", T0)
        self.assertEqual(set(ours), set(b3))
        self.assertEqual(set(ours["payload"]), set(b3["payload"]))

        with contextlib.redirect_stdout(io.StringIO()):
            msgs = run_demo(config.Settings())
        validator = MessageBuilder().validator
        for m in msgs:
            validator.validate(m)
        self.assertTrue(any(m["msg_type"] == "EVENT" and m["payload"]["event"] == "topology_change" for m in msgs))


if __name__ == "__main__":
    unittest.main()
