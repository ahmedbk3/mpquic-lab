"""Tests for the L3 agent (risk-aware multipath scheduler).

Run from the repository root:
    python3 -m unittest agents.l3.tests.test_l3 -v
"""
import contextlib
import io
import json
import os
import unittest

from agents.l3 import config
from agents.l3.applier import LogApplier, PicoquicApplier
from agents.l3.l3_agent import L3Agent, run_demo
from agents.l3.messages import MessageBuilder
from agents.l3.scheduler import (
    L3State,
    apply_admissible_paths,
    apply_path_state,
    apply_risk,
    apply_verdict,
    record_proposal,
    step,
)

T0 = 1_763_472_031_000


def make_adm(pid, ts=T0, ttl_ms=9000, seq=1):
    return {
        "schema_version": "1.0",
        "msg_type": "ADMISSIBLE_PATHS",
        "msg_id": "L4-%06d" % seq,
        "sender": "L4",
        "timestamp": ts,
        "ttl_ms": ttl_ms,
        "in_reply_to": None,
        "payload": {
            "path_id": pid, "rtt": None, "loss": None, "bandwidth": None,
            "risk": None, "confidence": None, "severity": None,
            "decision": "prefer" if pid == 0 else "normal",
            "links": ["h1-sA", "sA-h2"] if pid == 0 else ["h1-sB", "sB-h2"],
            "cost": 0.2,
        },
    }


def make_adm_empty(ts=T0, ttl_ms=9000, seq=1):
    return {
        "schema_version": "1.0",
        "msg_type": "ADMISSIBLE_PATHS",
        "msg_id": "L4-%06d" % seq,
        "sender": "L4",
        "timestamp": ts,
        "ttl_ms": ttl_ms,
        "in_reply_to": None,
        "payload": {
            "path_id": None, "rtt": None, "loss": None, "bandwidth": None,
            "risk": None, "confidence": None, "severity": None, "decision": None,
            "links": [], "cost": None,
        },
    }


def make_ps(pid, available=True, rtt=12.0, loss=0.3, bw=40.0, ts=T0, ttl_ms=1500, seq=1):
    return {
        "schema_version": "1.0",
        "msg_type": "PATH_STATE",
        "msg_id": "L2-%06d" % seq,
        "sender": "L2",
        "timestamp": ts,
        "ttl_ms": ttl_ms,
        "in_reply_to": None,
        "payload": {
            "path_id": pid, "rtt": rtt, "loss": loss, "bandwidth": bw,
            "risk": None, "confidence": 0.9, "severity": None, "decision": None,
            "jitter": 1.0, "available": available,
        },
    }


def make_risk(pid, risk=0.05, severity="low", ts=T0, ttl_ms=1500, seq=1):
    return {
        "schema_version": "1.0",
        "msg_type": "RISK",
        "msg_id": "L1-%06d" % seq,
        "sender": "L1",
        "timestamp": ts,
        "ttl_ms": ttl_ms,
        "in_reply_to": None,
        "payload": {
            "path_id": pid, "rtt": None, "loss": None, "bandwidth": None,
            "risk": risk, "confidence": 0.85, "severity": severity,
            "decision": "degrade" if severity == "high" else "normal",
        },
    }


def ready_state(settings=None, ts=T0, rtt0=10.0, rtt1=30.0):
    s = settings or config.Settings()
    st = L3State.from_settings(s)
    st = apply_admissible_paths(st, make_adm(0, ts=ts, seq=1))
    st = apply_admissible_paths(st, make_adm(1, ts=ts, seq=2))
    st = apply_path_state(st, make_ps(0, rtt=rtt0, loss=0.2, bw=30.0, ts=ts, seq=1))
    st = apply_path_state(st, make_ps(1, rtt=rtt1, loss=0.5, bw=30.0, ts=ts, seq=2))
    st = apply_risk(st, make_risk(0, risk=0.05, severity="low", ts=ts, seq=1))
    st = apply_risk(st, make_risk(1, risk=0.05, severity="low", ts=ts, seq=2))
    return st


class TestL3Scheduler(unittest.TestCase):
    def test_lower_cost_gets_larger_share_and_sums_to_100(self):
        s = config.Settings(max_change_points=50)
        st = ready_state(s, rtt0=8.0, rtt1=35.0)
        res = step(st, s, now_ms=T0 + 50)
        self.assertEqual(sum(res.split.values()), 100)
        self.assertGreater(res.split[0], res.split[1])
        self.assertLess(res.costs[0], res.costs[1])

    def test_single_path_gets_100(self):
        s = config.Settings()
        st = ready_state(s)
        st = apply_path_state(st, make_ps(1, available=False, ts=T0 + 10))
        res = step(st, s, now_ms=T0 + 20)
        self.assertEqual(res.split, {0: 100, 1: 0})
        self.assertEqual(res.actions[1], "remove")

    def test_no_path_emits_no_path_once_and_keeps_split(self):
        s = config.Settings()
        st = ready_state(s)
        st = apply_admissible_paths(st, make_adm_empty(ts=T0 + 10))

        r1 = step(st, s, now_ms=T0 + 20)
        self.assertTrue(r1.emit_no_path)
        self.assertEqual(r1.split, {0: 50, 1: 50})  # never cuts to 0/0

        r2 = step(r1.next_state, s, now_ms=T0 + 120)
        self.assertFalse(r2.emit_no_path)          # anti-repeat

    def test_high_risk_path_keeps_floor_share(self):
        s = config.Settings(max_change_points=50, high_risk_floor_share=10, high_risk_cap_share=20)
        st = ready_state(s, rtt0=10.0, rtt1=10.0)
        st = apply_risk(st, make_risk(1, risk=0.70, severity="high", ts=T0 + 10))
        res = step(st, s, now_ms=T0 + 20)
        self.assertGreaterEqual(res.split[1], 10)
        self.assertLessEqual(res.split[1], 20)
        self.assertEqual(sum(res.split.values()), 100)

    def test_per_decision_change_limit_and_min_delay_respected(self):
        s = config.Settings(max_change_points=10, min_change_interval_ms=200, important_change_points=5)
        st = ready_state(s, rtt0=5.0, rtt1=40.0)
        # Step 1: from 50/50 toward higher share on path 0, bounded to +10 -> 60/40
        r1 = step(st, s, now_ms=T0 + 50)
        self.assertEqual(r1.split, {0: 60, 1: 40})

        # Simulate VERDICT applying 60/40 at T0 + 55
        builder = MessageBuilder(s)
        p1 = builder.proposal(r1.split, r1.actions, 1, T0 + 50)
        st_after_v1 = record_proposal(r1.next_state, p1)
        st_after_v1, applied = apply_verdict(st_after_v1, {
            "schema_version": "1.0", "msg_type": "VERDICT", "msg_id": "L5-000001",
            "sender": "L5", "timestamp": T0 + 55, "ttl_ms": 100, "in_reply_to": p1["msg_id"],
            "payload": {"path_id": None, "rtt": None, "loss": None, "bandwidth": None,
                        "risk": None, "confidence": None, "severity": None, "decision": None,
                        "status": "approved", "split": {"0": 60, "1": 40}, "violated_rules": []},
        }, s, now_ms=T0 + 55)
        self.assertEqual(applied, {0: 60, 1: 40})

        # Step 2 at T0 + 150 (< 200 ms since T0 + 55): cooldown holds 60/40
        r2 = step(st_after_v1, s, now_ms=T0 + 150)
        self.assertEqual(r2.split, {0: 60, 1: 40})

        # Step 3 at T0 + 260 (>= 200 ms since T0 + 55): allowed to move another +10 -> 70/30
        r3 = step(r2.next_state, s, now_ms=T0 + 260)
        self.assertEqual(r3.split, {0: 70, 1: 30})

    def test_hysteresis_for_degrade_and_prefer(self):
        s = config.Settings(
            enter_degrade_risk=0.30, leave_degrade_risk=0.15,
            enter_degrade_cost=0.80, leave_degrade_cost=0.70,
            prefer_hysteresis_margin=0.05,
        )
        st = ready_state(s, rtt0=12.0, rtt1=15.0)
        r1 = step(st, s, now_ms=T0 + 10)
        self.assertEqual(r1.actions[0], "prefer")
        self.assertEqual(r1.actions[1], "normal")

        # Risk rises to 0.35 (>= 0.30) -> path 1 enters "degrade"
        st2 = apply_risk(r1.next_state, make_risk(1, risk=0.35, severity="medium", ts=T0 + 20))
        r2 = step(st2, s, now_ms=T0 + 30)
        self.assertEqual(r2.actions[1], "degrade")

        # Risk drops to 0.20 (above leave_degrade_risk=0.15) -> stays "degrade"
        st3 = apply_risk(r2.next_state, make_risk(1, risk=0.20, severity="low", ts=T0 + 40))
        r3 = step(st3, s, now_ms=T0 + 50)
        self.assertEqual(r3.actions[1], "degrade")

        # Risk drops to 0.10 (<= 0.15) -> leaves "degrade"
        st4 = apply_risk(r3.next_state, make_risk(1, risk=0.10, severity="low", ts=T0 + 60))
        r4 = step(st4, s, now_ms=T0 + 70)
        self.assertNotEqual(r4.actions[1], "degrade")

    def test_applied_split_equals_verdict_and_applier(self):
        s = config.Settings()
        applier = LogApplier()
        agent = L3Agent(s, applier=applier)
        agent.state = ready_state(s, rtt0=8.0, rtt1=35.0)

        out = agent.tick(now_ms=T0 + 50)
        prop_id = out[0]["msg_id"]
        verdict = {
            "schema_version": "1.0", "msg_type": "VERDICT", "msg_id": "L5-000010",
            "sender": "L5", "timestamp": T0 + 55, "ttl_ms": 100, "in_reply_to": prop_id,
            "payload": {"path_id": None, "rtt": None, "loss": None, "bandwidth": None,
                        "risk": None, "confidence": None, "severity": None, "decision": None,
                        "status": "corrected", "split": {"0": 80, "1": 20},
                        "violated_rules": ["security"]},
        }
        agent.handle_message(verdict, now_ms=T0 + 55)
        self.assertEqual(agent.state.last_applied_split, {0: 80, 1: 20})
        self.assertEqual(applier.last_split, {0: 80, 1: 20})

        with self.assertRaises(NotImplementedError):
            PicoquicApplier()

    def test_stale_input_handling_uses_until_ttl_then_absent(self):
        s = config.Settings()
        st = ready_state(s, ts=T0)
        # At T0 + 1000 (< 1500 ms ttl), both PATH_STATE are still fresh
        r_fresh = step(st, s, now_ms=T0 + 1000)
        self.assertEqual(len(r_fresh.costs), 2)

        # Replace path 1 PATH_STATE with an expired timestamp (older than ttl_ms=1500)
        st_stale = apply_path_state(st, make_ps(1, available=True, ts=T0 - 2000, ttl_ms=1500))
        with self.assertLogs("L3", level="INFO") as cm:
            r_stale = step(st_stale, s, now_ms=T0 + 100)
        self.assertEqual(r_stale.split, {0: 100, 1: 0})
        self.assertTrue(any("missing or stale PATH_STATE" in line for line in cm.output))

    def test_determinism_and_schema_validation(self):
        s = config.Settings()
        st = ready_state(s, rtt0=12.0, rtt1=25.0)
        r1 = step(st, s, now_ms=T0 + 50)
        r2 = step(st, s, now_ms=T0 + 50)
        self.assertEqual(r1.split, r2.split)
        self.assertEqual(r1.actions, r2.actions)
        self.assertEqual(r1.costs, r2.costs)

        annex_path = os.path.join(
            os.path.dirname(__file__), "..", "..", "l2", "tests", "annex_b_examples.json"
        )
        with open(annex_path, encoding="utf-8") as f:
            b4 = next(m for m in json.load(f) if m["msg_type"] == "PROPOSAL")
        builder = MessageBuilder(s)
        ours = builder.proposal(r1.split, r1.actions, r1.params_version, T0 + 50)
        self.assertEqual(set(ours), set(b4))
        self.assertEqual(set(ours["payload"]), set(b4["payload"]))
        builder.validator.validate(ours)

        with contextlib.redirect_stdout(io.StringIO()):
            demo_msgs = run_demo(s)
        for m in demo_msgs:
            builder.validator.validate(m)


if __name__ == "__main__":
    unittest.main()
