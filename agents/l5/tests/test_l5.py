"""Tests of the L5 agent (verification and guardrails).

Run from the repository root:
    python3 -m unittest agents.l5.tests.test_l5 -v

No Mininet needed: logic is tested with pure inputs and a fake clock, plus
a localhost ZeroMQ bus integration test.
"""
import json
import os
import socket
import threading
import time
import unittest

from agents.l5 import config
from agents.l5.l5_agent import L5Agent, run_demo
from agents.l5.messages import MessageBuilder, ValidationError
from agents.l5.rules import (
    L5State,
    apply_params_update,
    apply_path_state,
    apply_risk,
    verify,
)

T0 = 1_763_472_031_000


def make_path_state(path_id, available=True, bandwidth=80.0, confidence=0.9,
                    ts=T0, ttl_ms=1500, seq=1):
    return {
        "schema_version": "1.0",
        "msg_type": "PATH_STATE",
        "msg_id": "L2-%06d" % seq,
        "sender": "L2",
        "timestamp": ts,
        "ttl_ms": ttl_ms,
        "in_reply_to": None,
        "payload": {
            "path_id": path_id,
            "rtt": 12.0,
            "loss": 0.2,
            "bandwidth": bandwidth,
            "risk": None,
            "confidence": confidence,
            "severity": None,
            "decision": None,
            "jitter": 1.0,
            "available": available,
        },
    }


def make_risk(path_id, risk=0.1, severity="low", ts=T0, ttl_ms=1500, seq=1):
    return {
        "schema_version": "1.0",
        "msg_type": "RISK",
        "msg_id": "L1-%06d" % seq,
        "sender": "L1",
        "timestamp": ts,
        "ttl_ms": ttl_ms,
        "in_reply_to": None,
        "payload": {
            "path_id": path_id,
            "rtt": None,
            "loss": None,
            "bandwidth": None,
            "risk": risk,
            "confidence": 0.85,
            "severity": severity,
            "decision": "degrade" if severity == "high" else "normal",
        },
    }


def make_proposal(s0, s1, ts=T0, ttl_ms=100, params_version=1, seq=1):
    return {
        "schema_version": "1.0",
        "msg_type": "PROPOSAL",
        "msg_id": "L3-%06d" % seq,
        "sender": "L3",
        "timestamp": ts,
        "ttl_ms": ttl_ms,
        "in_reply_to": None,
        "payload": {
            "path_id": None,
            "rtt": None,
            "loss": None,
            "bandwidth": None,
            "risk": None,
            "confidence": None,
            "severity": None,
            "decision": None,
            "split": {"0": s0, "1": s1},
            "actions": {"0": "prefer", "1": "degrade"},
            "params_version": params_version,
        },
    }


def make_params_update(params_version=2, ts=T0, ttl_ms=2000, weights=None,
                       seuils=None, lam=0.2, seq=1):
    return {
        "schema_version": "1.0",
        "msg_type": "PARAMS_UPDATE",
        "msg_id": "R1-%06d" % seq,
        "sender": "R1",
        "timestamp": ts,
        "ttl_ms": ttl_ms,
        "in_reply_to": None,
        "payload": {
            "path_id": 1,
            "rtt": None,
            "loss": None,
            "bandwidth": None,
            "risk": None,
            "confidence": None,
            "severity": None,
            "decision": None,
            "params_version": params_version,
            "weights": weights if weights is not None else {
                "delay": 0.3, "loss": 0.2, "bandwidth": 0.15, "risk": 0.35
            },
            "seuils": seuils if seuils is not None else {"haut": 0.4, "bas": 0.25},
            "lambda": lam,
        },
    }


def base_state(settings=None, s0=50, s1=50, ts=T0):
    state = L5State.from_settings(settings)
    state = L5State(
        last_split={0: s0, 1: s1},
        params_version=state.params_version,
        path_states={
            0: make_path_state(0, available=True, ts=ts),
            1: make_path_state(1, available=True, ts=ts),
        },
    )
    return state


class TestRules(unittest.TestCase):
    def test_report_example_90_10_corrected_to_80_20(self):
        # Current split 60/40; path 0 capacity = 80% of demand (100 Mbps / 125 Mbps);
        # path 1 high-risk capped at 20%; max change = 20 points.
        settings = config.Settings(
            path_capacities_mbps={0: 100.0, 1: 100.0},
            demand_mbps=125.0,
            max_high_risk_share=20,
            max_change_points=20,
        )
        state = base_state(settings, s0=60, s1=40, ts=T0)
        state = apply_risk(state, make_risk(1, risk=0.62, severity="high", ts=T0))
        res = verify(make_proposal(90, 10, ts=T0 + 50), state, settings, now_ms=T0 + 60)
        self.assertEqual(res.status, "corrected")
        self.assertEqual(res.split, {0: 80, 1: 20})
        self.assertIn("capacity", res.violated_rules)
        self.assertIn("stability", res.violated_rules)

    def test_unavailable_path_gets_zero_percent(self):
        settings = config.Settings(max_change_points=100, demand_mbps=100.0)
        state = base_state(settings, s0=50, s1=50, ts=T0)
        state = apply_path_state(state, make_path_state(1, available=False, ts=T0))
        res = verify(make_proposal(70, 30, ts=T0 + 50), state, settings, now_ms=T0 + 60)
        self.assertEqual(res.status, "corrected")
        self.assertEqual(res.split, {0: 100, 1: 0})
        self.assertEqual(res.violated_rules, ["availability"])

    def test_high_risk_path_capped_and_never_cut_to_zero_when_available(self):
        settings = config.Settings(max_change_points=100, demand_mbps=100.0)
        state = base_state(settings, s0=80, s1=20, ts=T0)
        state = apply_risk(state, make_risk(1, risk=0.62, severity="high", ts=T0))

        # Proposing 50/50 caps risky path 1 at 20% -> 80/20
        res_cap = verify(make_proposal(50, 50, ts=T0 + 50), state, settings, now_ms=T0 + 60)
        self.assertEqual(res_cap.status, "corrected")
        self.assertEqual(res_cap.split, {0: 80, 1: 20})
        self.assertEqual(res_cap.violated_rules, ["security"])

        # Proposing 100/0 does not cut risky available path 1 to 0% -> keeps >= 1%
        res_nonzero = verify(make_proposal(100, 0, ts=T0 + 50), state, settings, now_ms=T0 + 60)
        self.assertEqual(res_nonzero.status, "corrected")
        self.assertEqual(res_nonzero.split, {0: 99, 1: 1})
        self.assertEqual(res_nonzero.violated_rules, ["security"])

        # Unless path 1 is unavailable, in which case it gets 0%
        down_state = apply_path_state(state, make_path_state(1, available=False, ts=T0))
        res_down = verify(make_proposal(100, 0, ts=T0 + 50), down_state, settings, now_ms=T0 + 60)
        self.assertEqual(res_down.status, "approved")
        self.assertEqual(res_down.split, {0: 100, 1: 0})

    def test_stability_max_change_and_cooldown(self):
        settings = config.Settings(
            max_change_points=20,
            min_steps_between_changes=2,
            demand_mbps=100.0,
        )
        state = base_state(settings, s0=50, s1=50, ts=T0)

        # Change larger than max_change_points (50 -> 90 clamped to 70)
        r1 = verify(make_proposal(90, 10, ts=T0 + 50), state, settings, now_ms=T0 + 60)
        self.assertEqual(r1.status, "corrected")
        self.assertEqual(r1.split, {0: 70, 1: 30})
        self.assertEqual(r1.violated_rules, ["stability"])

        # Immediate next step (too soon: 1 step < min_steps_between_changes=2)
        r2 = verify(make_proposal(80, 20, ts=T0 + 150), r1.next_state, settings, now_ms=T0 + 160)
        self.assertEqual(r2.status, "corrected")
        self.assertEqual(r2.split, {0: 70, 1: 30})
        self.assertEqual(r2.violated_rules, ["stability"])

        # Step after cooldown (2 steps since r1) -> change allowed and approved
        r3 = verify(make_proposal(80, 20, ts=T0 + 250), r2.next_state, settings, now_ms=T0 + 260)
        self.assertEqual(r3.status, "approved")
        self.assertEqual(r3.split, {0: 80, 1: 20})

    def test_no_compliant_split_returns_kept(self):
        settings = config.Settings(demand_mbps=100.0)
        state = base_state(settings, s0=60, s1=40, ts=T0)
        # Both paths unavailable -> empty intersection -> kept 60/40
        state = apply_path_state(state, make_path_state(0, available=False, ts=T0))
        state = apply_path_state(state, make_path_state(1, available=False, ts=T0))
        res = verify(make_proposal(50, 50, ts=T0 + 50), state, settings, now_ms=T0 + 60)
        self.assertEqual(res.status, "kept")
        self.assertEqual(res.split, {0: 60, 1: 40})
        self.assertIn("availability", res.violated_rules)

    def test_stale_params_version_and_stale_proposal_rejected(self):
        settings = config.Settings()
        state = base_state(settings, s0=50, s1=50, ts=T0)

        # Update to params_version=2 (ttl=2000 ms)
        state, accepted, _ = apply_params_update(
            state, make_params_update(params_version=2, ts=T0, ttl_ms=2000), settings, now_ms=T0 + 10
        )
        self.assertTrue(accepted)

        # Proposal carrying old params_version=1 -> kept
        res_old_pv = verify(make_proposal(50, 50, ts=T0 + 50, params_version=1),
                            state, settings, now_ms=T0 + 60)
        self.assertEqual(res_old_pv.status, "kept")
        self.assertEqual(res_old_pv.split, {0: 50, 1: 50})
        self.assertIn("stale_params_version", res_old_pv.violated_rules)

        # Proposal exceeding its own ttl_ms -> kept
        res_stale_prop = verify(make_proposal(50, 50, ts=T0 + 50, ttl_ms=100, params_version=2),
                                state, settings, now_ms=T0 + 500)
        self.assertEqual(res_stale_prop.status, "kept")
        self.assertIn("stale_proposal", res_stale_prop.violated_rules)

        # Proposal after params_version expiry (T0 + 2000 exceeded at T0 + 2500) -> kept
        res_exp_pv = verify(make_proposal(50, 50, ts=T0 + 2450, ttl_ms=100, params_version=2),
                            state, settings, now_ms=T0 + 2500)
        self.assertEqual(res_exp_pv.status, "kept")
        self.assertIn("expired_params_version", res_exp_pv.violated_rules)

    def test_params_update_outside_allowed_ranges_is_rejected(self):
        settings = config.Settings()
        state = base_state(settings, ts=T0)
        bad_cases = [
            make_params_update(params_version=0, ts=T0),
            make_params_update(params_version=2, weights={"delay": 0.9, "loss": 0.9}, ts=T0),
            make_params_update(params_version=2, seuils={"haut": 1.2, "bas": 0.2}, ts=T0),
            make_params_update(params_version=2, seuils={"haut": 0.2, "bas": 0.5}, ts=T0),
            make_params_update(params_version=2, lam=-0.1, ts=T0),
        ]
        for msg in bad_cases:
            with self.assertLogs("L5", level="WARNING"):
                next_s, ok, _ = apply_params_update(state, msg, settings, now_ms=T0 + 5)
            self.assertFalse(ok)
            self.assertEqual(next_s.params_version, 1)

    def test_consecutive_refusals_emit_agent_disagreement_once_until_reset(self):
        settings = config.Settings(disagreement_threshold=3, max_change_points=20, demand_mbps=125.0)
        agent = L5Agent(settings)
        agent.handle_path_state(make_path_state(0, ts=T0))
        agent.handle_path_state(make_path_state(1, ts=T0))

        # 4 consecutive refused proposals (99/1 violates capacity<=80% and stability/cooldown).
        events = []
        for i in range(1, 5):
            msgs = agent.handle_proposal(
                make_proposal(99, 1, ts=T0 + i * 100, seq=i), now_ms=T0 + i * 100 + 10
            )
            events.extend(m for m in msgs if m["msg_type"] == "EVENT")

        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["payload"]["event"], "agent_disagreement")

        # An approved proposal resets the counter
        msgs_ok = agent.handle_proposal(
            make_proposal(70, 30, ts=T0 + 600, seq=5), now_ms=T0 + 610
        )
        self.assertEqual(msgs_ok[0]["payload"]["status"], "approved")
        self.assertEqual(agent.state.consecutive_refusals, 0)

        # 3 new refusals fire agent_disagreement again
        events_after = []
        for i in range(6, 9):
            msgs = agent.handle_proposal(
                make_proposal(100, 0, ts=T0 + i * 100, seq=i), now_ms=T0 + i * 100 + 10
            )
            events_after.extend(m for m in msgs if m["msg_type"] == "EVENT")
        self.assertEqual(len(events_after), 1)

    def test_determinism_same_inputs_give_identical_verdict(self):
        settings = config.Settings(demand_mbps=125.0)
        state = base_state(settings, s0=60, s1=40, ts=T0)
        state = apply_risk(state, make_risk(1, risk=0.62, severity="high", ts=T0))
        prop = make_proposal(90, 10, ts=T0 + 50)

        r1 = verify(prop, state, settings, now_ms=T0 + 60)
        r2 = verify(prop, state, settings, now_ms=T0 + 60)
        self.assertEqual(r1.status, r2.status)
        self.assertEqual(r1.split, r2.split)
        self.assertEqual(r1.violated_rules, r2.violated_rules)
        self.assertEqual(r1.emit_disagreement, r2.emit_disagreement)

    def test_missing_or_stale_inputs_skip_capacity_and_security(self):
        settings = config.Settings(demand_mbps=200.0)  # would cap each path at 50% if fresh
        state = L5State.from_settings(settings)       # no PATH_STATE and no RISK
        with self.assertLogs("L5", level="INFO") as cm:
            res = verify(make_proposal(70, 30, ts=T0), state, settings, now_ms=T0 + 10)
        self.assertEqual(res.status, "approved")
        self.assertTrue(any("capacity rule skipped" in line for line in cm.output))


class TestMessagesAndSchema(unittest.TestCase):
    def test_all_built_messages_validate_against_schema(self):
        builder = MessageBuilder()
        v = builder.verdict("L3-000001", "corrected", {0: 80, 1: 20}, ["capacity", "stability"], T0)
        e = builder.event("agent_disagreement", "medium", {"consecutive_refusals": 3}, T0,
                          in_reply_to="L3-000003")
        builder.validator.validate(v)
        builder.validator.validate(e)
        self.assertEqual(v["in_reply_to"], "L3-000001")
        self.assertEqual(v["ttl_ms"], 100)
        self.assertEqual(v["payload"]["split"], {"0": 80, "1": 20})
        self.assertIsNone(e["ttl_ms"])

    def test_invalid_verdict_rejected(self):
        builder = MessageBuilder()
        with self.assertRaises(ValidationError):
            builder.verdict("L3-000001", "bogus", {0: 50, 1: 50}, [], T0)
        with self.assertRaises(ValidationError):
            builder.verdict("L3-000001", "approved", {0: 60, 1: 60}, [], T0)

    def test_verdict_matches_annex_b_shape(self):
        annex_path = os.path.join(
            os.path.dirname(__file__), "..", "..", "l2", "tests", "annex_b_examples.json"
        )
        with open(annex_path, encoding="utf-8") as f:
            b_verdict = next(m for m in json.load(f) if m["msg_type"] == "VERDICT")
        ours = MessageBuilder().verdict("L3-004410", "corrected", {0: 80, 1: 20},
                                        ["capacity", "stability"], T0)
        self.assertEqual(set(ours), set(b_verdict))
        self.assertEqual(set(ours["payload"]), set(b_verdict["payload"]))
        self.assertEqual(ours["ttl_ms"], b_verdict["ttl_ms"])

    def test_no_bus_demo_runs_and_produces_valid_messages(self):
        import contextlib
        import io
        settings = config.Settings(demand_mbps=125.0)
        with contextlib.redirect_stdout(io.StringIO()):
            messages = run_demo(settings)
        validator = MessageBuilder(settings).validator
        for m in messages:
            validator.validate(m)
        verdicts = [m for m in messages if m["msg_type"] == "VERDICT"]
        events = [m for m in messages if m["msg_type"] == "EVENT"]
        self.assertEqual(verdicts[2]["payload"]["status"], "corrected")
        self.assertEqual(verdicts[2]["payload"]["split"], {"0": 80, "1": 20})
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["payload"]["event"], "agent_disagreement")


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class TestBusIntegration(unittest.TestCase):
    """Real ZeroMQ: proxy + L5 agent + publisher/subscriber on localhost."""

    def test_l5_receives_inputs_and_publishes_validated_verdict(self):
        from agents.l5.l5_agent import run_forever
        from common import bus

        pub_ep = "tcp://127.0.0.1:%d" % free_port()
        sub_ep = "tcp://127.0.0.1:%d" % free_port()
        threading.Thread(target=bus.run_proxy, args=(pub_ep, sub_ep), daemon=True).start()
        time.sleep(0.3)

        settings = config.Settings(demand_mbps=125.0)
        agent = L5Agent(settings)
        stop = threading.Event()
        thread = threading.Thread(
            target=run_forever,
            daemon=True,
            kwargs=dict(agent=agent, use_bus=True, pub_endpoint=pub_ep,
                        sub_endpoint=sub_ep, stop_event=stop),
        )
        thread.start()

        listener = bus.make_subscriber(["VERDICT", "EVENT"], sub_ep)
        sender = bus.make_publisher(pub_ep)
        time.sleep(0.8)  # let ZeroMQ subscriptions propagate

        try:
            now = int(time.time() * 1000)
            bus.publish(sender, make_path_state(0, available=True, ts=now, seq=1))
            bus.publish(sender, make_path_state(1, available=True, ts=now, seq=2))
            time.sleep(0.1)

            bus.publish(sender, make_proposal(60, 40, ts=int(time.time() * 1000), seq=1))
            time.sleep(0.1)
            bus.publish(sender, make_proposal(60, 40, ts=int(time.time() * 1000), seq=2))
            time.sleep(0.1)
            bus.publish(sender, make_risk(1, risk=0.62, severity="high",
                                          ts=int(time.time() * 1000), seq=1))
            time.sleep(0.1)
            bus.publish(sender, make_proposal(90, 10, ts=int(time.time() * 1000), seq=3))

            received = []
            deadline = time.monotonic() + 2.0
            while len(received) < 3 and time.monotonic() < deadline:
                msg = bus.receive(listener, 200)
                if msg is not None:
                    received.append(msg)
        finally:
            stop.set()
            thread.join(3)
            sender.close()
            listener.close()

        self.assertEqual(len(received), 3)
        validator = MessageBuilder(settings).validator
        for msg in received:
            validator.validate(msg)
        self.assertEqual(received[2]["in_reply_to"], "L3-000003")
        self.assertEqual(received[2]["payload"]["status"], "corrected")
        self.assertEqual(received[2]["payload"]["split"], {"0": 80, "1": 20})
        self.assertEqual(received[2]["payload"]["violated_rules"], ["capacity", "stability"])


if __name__ == "__main__":
    unittest.main()
