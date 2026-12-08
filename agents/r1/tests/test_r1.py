"""Tests of R1, of its relay, and of the way the other agents use the parameters.

    python3 -m unittest agents.r1.tests.test_r1 -v

The L1 tests need numpy and pandas (image mpquic-lab:l1); they are skipped otherwise.
"""
import io
import json
import os
import socket
import threading
import time
import unittest
import unittest.mock
from contextlib import redirect_stdout

from jsonschema import Draft7Validator

from agents.l3.l3_agent import L3Agent
from agents.l5.l5_agent import L5Agent
from agents.r1 import config, relay as relay_module
from agents.r1.policy import check_limits, make_values
from agents.r1.r1_agent import R1Agent, run_server
from agents.r1.relay import DEGRADED, NOMINAL, Relay

try:
    import numpy  # noqa: F401
    import pandas  # noqa: F401
    HAS_PANDAS = True
except ImportError:
    HAS_PANDAS = False

T0 = 1_763_472_031_000
with open(config.SCHEMA_PATH, encoding="utf-8") as _f:
    SCHEMA = Draft7Validator(json.load(_f))
ANNEX_B = os.path.join(config.REPO_ROOT, "agents", "l2", "tests", "annex_b_examples.json")
_numbers = iter(range(1, 100000))


def event(name, path_id=1, ts=T0, context=None, sender="L1", msg_id=None):
    return {
        "schema_version": "1.0", "msg_type": "EVENT",
        "msg_id": msg_id or "%s-%06d" % (sender, next(_numbers)), "sender": sender,
        "timestamp": ts, "ttl_ms": None, "in_reply_to": None,
        "payload": {"path_id": path_id, "rtt": None, "loss": None, "bandwidth": None,
                    "risk": None, "confidence": None, "severity": "high", "decision": None,
                    "event": name, "context": context or {}},
    }


def decide(r1, events, now, kind="events", version=1):
    request = {"kind": kind, "request_id": "CALL-%06d" % next(_numbers),
               "events": events, "params_version": version}
    return r1.handle(request, now)["update"]


def risk_weight(update):
    return update["payload"]["weights"]["risk"]


class TestR1(unittest.TestCase):
    def test_risk_high_gives_the_annex_b_update(self):
        update = decide(R1Agent(), [event("risk_high", msg_id="L1-000483")], T0 + 100)
        with open(ANNEX_B) as f:
            annex = next(e for e in json.load(f) if e["msg_type"] == "PARAMS_UPDATE")
        self.assertEqual(list(SCHEMA.iter_errors(update)), [])
        self.assertEqual(set(update), set(annex))
        self.assertEqual(update["in_reply_to"], "L1-000483")
        self.assertEqual(update["ttl_ms"], annex["ttl_ms"])
        for key in ("path_id", "params_version", "weights", "seuils", "lambda"):
            self.assertEqual(update["payload"][key], annex["payload"][key], key)

    def test_renewal_keeps_the_version_and_cleared_restores_defaults(self):
        r1 = R1Agent()
        first = decide(r1, [event("risk_high", ts=T0)], T0)
        again = decide(r1, [event("risk_high", ts=T0 + 1500, context={"renewal": True})], T0 + 1500)
        self.assertEqual(again["payload"]["params_version"], first["payload"]["params_version"])
        back = decide(r1, [event("risk_cleared", ts=T0 + 4500)], T0 + 4500)
        self.assertEqual(back["payload"]["params_version"], 3)
        self.assertEqual(back["payload"]["weights"], make_values()["weights"])
        self.assertEqual(back["payload"]["lambda"], config.DEFAULT_LAMBDA)

    def test_other_path_still_attacked_keeps_the_alert(self):
        r1 = R1Agent()
        decide(r1, [event("risk_high", 0, T0), event("risk_high", 1, T0)], T0)
        update = decide(r1, [event("risk_cleared", 0, T0 + 1000)], T0 + 1000)
        self.assertEqual(risk_weight(update), 0.35)

    def test_false_alarm_speeds_up_forgetting(self):
        r1 = R1Agent()
        decide(r1, [event("risk_high", ts=T0)], T0)
        back = decide(r1, [event("risk_cleared", ts=T0 + 1000)], T0 + 1000)
        self.assertEqual(back["payload"]["lambda"], config.LAMBDA_FAST)
        # next alert: not slowed at once ...
        alert = decide(r1, [event("risk_high", ts=T0 + 8000)], T0 + 8000)
        self.assertEqual(alert["payload"]["lambda"], config.DEFAULT_LAMBDA)
        # ... but slowed if the attack persists
        for t in (9500, 11000, 12500):
            alert = decide(r1, [event("risk_high", ts=T0 + t, context={"renewal": True})], T0 + t)
        self.assertEqual(alert["payload"]["lambda"], config.LAMBDA_SLOW)

    def test_degradation_without_attack_adjusts_quality_weights(self):
        update = decide(R1Agent(), [event("path_degraded", sender="L2")], T0)
        self.assertEqual(update["payload"]["weights"], config.WEIGHTS["degraded"])

    def test_degradation_during_attack_keeps_attack_weights(self):
        r1 = R1Agent()
        decide(r1, [event("risk_high")], T0)
        update = decide(r1, [event("path_degraded", ts=T0 + 100, sender="L2")], T0 + 100)
        self.assertEqual(risk_weight(update), 0.35)

    def test_disagreement(self):
        def refusal(rules):
            return [event("agent_disagreement", None, context={"violated_rules": rules},
                          sender="L5")]
        self.assertEqual(risk_weight(decide(R1Agent(), refusal(["security"]), T0)), 0.35)
        self.assertEqual(decide(R1Agent(), refusal(["capacity"]), T0)["payload"]["weights"],
                         config.WEIGHTS["capacity"])
        self.assertIsNone(decide(R1Agent(), refusal(["stability"]), T0))

    def test_events_without_new_parameters_are_acknowledged(self):
        for name in ("path_down", "no_path", "topology_change", "agent_silent"):
            with self.assertLogs("R1", "DEBUG"):
                self.assertIsNone(decide(R1Agent(), [event(name)], T0), name)

    def test_stale_event_is_ignored(self):
        with self.assertLogs("R1", "WARNING"):
            self.assertIsNone(decide(R1Agent(), [event("risk_high", ts=T0)], T0 + 5000))

    def test_every_weight_set_respects_the_limits(self):
        for name in config.WEIGHTS:
            self.assertIsNone(check_limits(make_values(name)), name)
        bad = make_values("attack")
        bad["seuils"] = {"haut": 0.30, "bas": 0.35}
        self.assertIsNotNone(check_limits(bad))

    def test_restarted_r1_continues_the_version(self):
        update = decide(R1Agent(), [event("risk_high")], T0, version=7)
        self.assertEqual(update["payload"]["params_version"], 8)

    def test_retried_request_gets_the_same_answer(self):
        r1 = R1Agent()
        request = {"kind": "events", "request_id": "CALL-1", "events": [event("risk_high")]}
        self.assertIs(r1.handle(request, T0), r1.handle(request, T0 + 100))


class Link:
    """A relay and R1 connected directly, with a fake clock. `up` cuts the link."""

    def __init__(self, mode="event"):
        self.relay, self.r1 = Relay(mode=mode), R1Agent()
        self.up, self.published, self.requests, self.now = True, [], [], T0

    def run(self, out):
        for message in out[0]:
            if message.get("msg_type") != "HEARTBEAT":
                self.requests.append(message)
            if self.up:
                self.run(self.relay.on_reply(self.r1.handle(message, self.now), self.now))
        self.published += [m for m in out[1] if m["msg_type"] != "R1_EXCHANGE"]

    def send(self, message):
        self.run(self.relay.on_bus(message, self.now))

    def advance(self, ms, step=50):
        for _ in range(ms // step):
            self.now += step
            self.run(self.relay.tick(self.now))

    def updates(self):
        return [m for m in self.published if m["msg_type"] == "PARAMS_UPDATE"]


class TestRelay(unittest.TestCase):
    def test_events_of_one_window_make_one_call(self):
        link = Link()
        link.send(event("risk_high", 0, link.now))
        link.send(event("path_degraded", 1, link.now, sender="L2"))
        link.advance(200)
        self.assertEqual(len(link.requests), 1)
        self.assertEqual(len(link.requests[0]["events"]), 2)
        self.assertEqual(len(link.updates()), 1)
        self.assertEqual(link.relay.counters["calls"], 1)

    def test_repetition_is_filtered_but_renewal_passes(self):
        link = Link()
        link.send(event("risk_high", 1, link.now))
        link.advance(200)
        link.send(event("risk_high", 1, link.now))                       # too soon
        link.send(event("risk_high", 1, link.now, {"renewal": True}))    # allowed
        link.advance(200)
        self.assertEqual(link.relay.counters["filtered"], 1)
        self.assertEqual(link.relay.counters["calls"], 2)

    def test_duplicate_and_stale_events_are_dropped(self):
        link = Link()
        message = event("risk_high", 1, link.now)
        link.send(message)
        link.send(message)
        link.send(event("risk_high", 0, link.now - 10_000))
        self.assertEqual(link.relay.counters["filtered"], 2)

    def test_acknowledgement_without_change_is_counted(self):
        link = Link()
        link.send(event("no_path", None, link.now, sender="L3"))
        link.advance(200)
        self.assertEqual((link.relay.counters["acks"], link.updates()), (1, []))

    def test_degraded_then_recovery(self):
        link = Link()
        link.up = False
        link.send(event("risk_high", 1, link.now))
        link.advance(1000)                               # 2 tries, then give up
        self.assertEqual(link.relay.state, DEGRADED)
        self.assertEqual(link.relay.counters["retries"], 1)
        self.assertEqual(link.relay.counters["timeouts"], 1)
        link.send(event("path_degraded", 0, link.now, sender="L2"))      # only kept
        calls = link.relay.counters["calls"]
        link.advance(500)
        self.assertEqual(link.relay.counters["calls"], calls)
        link.up = True
        link.advance(1100)                               # next probe is answered
        self.assertEqual(link.relay.state, NOMINAL)
        summary = link.requests[-1]
        self.assertEqual(summary["kind"], "summary")
        self.assertEqual([e["payload"]["event"] for e in summary["events"]],
                         ["risk_high", "path_degraded"])
        self.assertEqual(risk_weight(link.updates()[-1]), 0.35)

    def test_silent_r1_is_detected_by_the_probes(self):
        link = Link()
        link.up = False
        link.advance(4000)
        self.assertEqual(link.relay.state, DEGRADED)

    def test_slow_answers_lead_to_degraded(self):
        relay, r1 = Relay(), R1Agent()
        now = T0
        for i in range(3):
            relay.on_bus(event("no_path", i, now, sender="L3"), now)
            request = relay.tick(now + 100)[0][0]
            reply = r1.handle(request, now + 100)
            relay.on_reply(reply, now + 100 + 400)       # 400 ms > T_slow = 300 ms
            now += 2000
        self.assertEqual(relay.state, DEGRADED)

    def test_late_answer_is_ignored(self):
        relay, r1 = Relay(), R1Agent()
        relay.on_bus(event("risk_high", 1, T0), T0)
        request = next(m for m in relay.tick(T0 + 100)[0] if "request_id" in m)
        reply = r1.handle(request, T0 + 100)
        relay.tick(T0 + 400)
        relay.tick(T0 + 700)                             # gave up
        self.assertEqual(relay.on_reply(reply, T0 + 800), ([], []))
        self.assertEqual(relay.counters["late"], 1)

    def test_silent_agent_is_reported_once(self):
        link = Link()
        link.send({"msg_type": "RISK", "sender": "L1", "ttl_ms": 1500, "payload": {"path_id": 1}})
        link.advance(5000)
        silent = [m for m in link.published if m["msg_type"] == "EVENT"]
        self.assertEqual(len(silent), 1)
        self.assertEqual(silent[0]["payload"]["context"]["agent"], "L1")
        self.assertEqual(list(SCHEMA.iter_errors(silent[0])), [])

    def test_systematic_mode_calls_at_every_step(self):
        link = Link(mode="systematic")
        for _ in range(25):
            link.now += 100
            link.send({"msg_type": "PROPOSAL", "sender": "L3", "ttl_ms": 100, "payload": {}})
        self.assertEqual(link.relay.counters["calls"], 25)

    def test_offline_demo(self):
        with redirect_stdout(io.StringIO()), unittest.mock.patch("sys.stderr", io.StringIO()):
            published = relay_module.run_demo()
        self.assertTrue(published)
        self.assertTrue(all(SCHEMA.is_valid(m) for m in published))


def proposal(version, ts, number=1):
    return {
        "schema_version": "1.0", "msg_type": "PROPOSAL", "msg_id": "L3-%06d" % number,
        "sender": "L3", "timestamp": ts, "ttl_ms": 100, "in_reply_to": None,
        "payload": {"path_id": None, "rtt": None, "loss": None, "bandwidth": None,
                    "risk": None, "confidence": None, "severity": None, "decision": None,
                    "split": {"0": 50, "1": 50}, "actions": {"0": "normal", "1": "normal"},
                    "params_version": version},
    }


class TestWithTheAgents(unittest.TestCase):
    def test_no_renewal_once_the_parameters_expired(self):
        from common.renewal import renewal_due
        self.assertFalse(renewal_due(None, T0, T0 + 5000))           # R1 never answered
        self.assertFalse(renewal_due(T0 + 2000, T0, T0 + 200))       # still valid for long
        self.assertTrue(renewal_due(T0 + 2000, T0, T0 + 1500))       # about to expire
        self.assertFalse(renewal_due(T0 + 2000, T0, T0 + 2500))      # already expired

    def test_l3_and_l5_use_the_new_version_then_expire(self):
        update = decide(R1Agent(), [event("risk_high")], T0)
        l3, l5 = L3Agent(), L5Agent()
        l3.handle_message(update, now_ms=T0 + 10)
        l5.handle_message(update, now_ms=T0 + 10)
        verdict = l5.handle_message(proposal(2, T0 + 20), now_ms=T0 + 25)[0]
        self.assertNotIn("stale_params_version", verdict["payload"]["violated_rules"])
        later = l3.tick(T0 + 3000)[0]
        self.assertEqual(later["payload"]["params_version"], 1)
        verdict = l5.handle_message(later, now_ms=T0 + 3005)[0]
        self.assertNotIn("expired_params_version", verdict["payload"]["violated_rules"])

    @unittest.skipUnless(HAS_PANDAS, "needs numpy and pandas")
    def test_l1_uses_thresholds_and_renews(self):
        from agents.l1.l1_agent import L1Agent
        from agents.l1.tests.test_l1 import FakeModel, FakeSource
        source = FakeSource()
        source.attack[1] = True
        l1, relay, r1 = L1Agent(source, FakeModel()), Relay(), R1Agent()
        events, versions = [], []
        for i in range(1, 60):                           # 100 ms steps
            now = T0 + i * 100
            if i == 40:
                source.attack[1] = False
            if i % 5 == 0:
                for message in l1.tick(now, i / 10):
                    if message["msg_type"] == "EVENT":
                        events.append(message)
                        relay.on_bus(message, now)
            to_r1, to_bus = relay.tick(now)
            for request in to_r1:
                for update in relay.on_reply(r1.handle(request, now), now)[1]:
                    if update["msg_type"] == "PARAMS_UPDATE":
                        self.assertTrue(l1.handle_params_update(update, now))
                        versions.append(update["payload"]["params_version"])
        names = [(e["payload"]["event"], bool(e["payload"]["context"].get("renewal")))
                 for e in events]
        self.assertEqual(names[0], ("risk_high", False))
        self.assertIn(("risk_high", True), names)
        self.assertEqual(versions[0], 2)

    @unittest.skipUnless(HAS_PANDAS, "needs numpy and pandas")
    def test_l1_thresholds_from_r1(self):
        from agents.l1.l1_agent import L1Agent
        from agents.l1.tests.test_l1 import FakeModel, FakeSource
        l1 = L1Agent(FakeSource(), FakeModel())
        update = decide(R1Agent(), [event("risk_high")], T0)
        update["payload"]["seuils"] = {"haut": 0.5, "bas": 0.2}
        self.assertTrue(l1.handle_params_update(update, T0))
        self.assertEqual((l1.high, l1.low, l1.settings.lam), (0.5, 0.2, 0.2))
        l1.expire_params(T0 + 3000)
        self.assertEqual((l1.high, l1.low, l1.settings.lam), (0.4, 0.25, 0.5))


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class TestRealSockets(unittest.TestCase):
    def test_event_to_params_update_on_the_bus(self):
        from common import bus
        pub_ep, sub_ep, r1_ep = ("tcp://127.0.0.1:%d" % free_port() for _ in range(3))
        threading.Thread(target=bus.run_proxy, args=(pub_ep, sub_ep), daemon=True).start()
        stop = threading.Event()
        threads = [
            threading.Thread(target=run_server, args=(R1Agent(), r1_ep),
                             kwargs={"stop_event": stop}, daemon=True),
            threading.Thread(target=relay_module.run_forever, args=(Relay(),),
                             kwargs={"r1_endpoint": r1_ep, "pub_endpoint": pub_ep,
                                     "sub_endpoint": sub_ep, "stop_event": stop}, daemon=True)]
        for thread in threads:
            thread.start()
        listener = bus.make_subscriber(["PARAMS_UPDATE"], sub_ep)
        sender = bus.make_publisher(pub_ep)
        time.sleep(1.0)
        bus.publish(sender, event("risk_high", ts=int(time.time() * 1000)))
        update = bus.receive(listener, 3000)
        stop.set()
        for thread in threads:
            thread.join(3)
        sender.close()
        listener.close()
        self.assertIsNotNone(update)
        self.assertEqual(risk_weight(update), 0.35)


if __name__ == "__main__":
    unittest.main()
