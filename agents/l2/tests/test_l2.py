"""Tests of the L2 agent.  Run from the repository root:

    python3 -m unittest agents.l2.tests.test_l2 -v

No Mininet needed: the logic is tested with invented measurements and a fake clock.
"""
import socket
import threading
import time
import unittest

from agents.l2 import config
from agents.l2.l2_agent import L2Agent
from agents.l2.messages import MessageBuilder, ValidationError
from agents.l2.path_stats import PathStats, Sample, smooth
from agents.l2.sources import SimulatedSource, parse_dump_ports, parse_ping_rtt

T0 = 1_000_000          # start of the fake clock (ms)
PERIOD_MS = 500


def sample(now, rtt=10.0, loss=0.0, bandwidth=50.0, **kwargs):
    return Sample(0, now, rtt_ms=rtt, loss_pct=loss, bandwidth_mbps=bandwidth, **kwargs)


class TestSmoothing(unittest.TestCase):
    def test_seven_eighths_one_eighth(self):
        self.assertAlmostEqual(smooth(10.0, 18.0, 1 / 8), 11.0)    # 7/8*10 + 1/8*18

    def test_first_value_and_missing_value(self):
        self.assertEqual(smooth(None, 5.0, 1 / 8), 5.0)
        self.assertEqual(smooth(7.0, None, 1 / 8), 7.0)


class TestPathStats(unittest.TestCase):
    def setUp(self):
        self.stats = PathStats(0)
        self.now = T0

    def step(self, s, risk_high=False):
        """One period: returns the events."""
        self.now += PERIOD_MS
        if callable(s):
            s = s(self.now)
        return self.stats.update(s, self.now, risk_high)

    def test_first_sample_activates_path_with_low_confidence(self):
        self.assertFalse(self.stats.available)          # not validated yet
        self.step(lambda t: sample(t))
        snap = self.stats.snapshot()
        self.assertTrue(snap["available"])
        self.assertEqual(snap["rtt"], 10.0)
        self.assertEqual(snap["jitter"], 0.0)
        self.assertEqual(snap["confidence"], 0.1)       # 1 sample out of 10

    def test_confidence_grows_to_one(self):
        for _ in range(10):
            self.step(lambda t: sample(t))
        self.assertEqual(self.stats.snapshot()["confidence"], 1.0)

    def test_jitter_is_smoothed_difference_of_successive_rtt(self):
        self.step(lambda t: sample(t, rtt=10.0))
        self.step(lambda t: sample(t, rtt=18.0))
        # raw difference 8 ms, smoothed with 1/8 from 0 -> 1.0
        self.assertAlmostEqual(self.stats.jitter, 1.0)

    def test_missing_data_confidence_zero_then_path_down_once(self):
        for _ in range(10):
            self.step(lambda t: sample(t))
        events = [self.step(None) for _ in range(3)]
        self.assertEqual(self.stats.snapshot()["confidence"], 0.0)   # from the 1st missed period
        self.assertEqual(events, [[], [], ["path_down"]])             # after 3 missed periods
        self.assertFalse(self.stats.available)
        self.assertEqual(self.step(None), [])                         # no second path_down

    def test_stale_sample_is_treated_as_missing(self):
        for _ in range(10):
            self.step(lambda t: sample(t))
        events = [self.step(lambda t: sample(t - 5000)) for _ in range(3)]
        self.assertEqual(events[-1], ["path_down"])

    def test_recovery_restarts_from_scratch(self):
        for _ in range(10):
            self.step(lambda t: sample(t, rtt=10.0))
        for _ in range(3):
            self.step(None)
        self.step(lambda t: sample(t, rtt=40.0))
        snap = self.stats.snapshot()
        self.assertTrue(snap["available"])               # back as soon as measurements resume
        self.assertEqual(snap["rtt"], 40.0)              # old smoothed value forgotten
        self.assertEqual(snap["confidence"], 0.1)        # like a path just activated

    def test_idle_path_keeps_values_confidence_falls_stays_available(self):
        for _ in range(10):
            self.step(lambda t: sample(t, rtt=10.0))
        before = self.stats.snapshot()["confidence"]
        events = [self.step(lambda t: Sample(0, t, bandwidth_mbps=0.0, idle=True))
                  for _ in range(5)]
        snap = self.stats.snapshot()
        self.assertEqual(events, [[]] * 5)
        self.assertTrue(snap["available"])
        self.assertEqual(snap["rtt"], 10.0)              # last smoothed value kept
        self.assertLess(snap["confidence"], before)
        self.assertGreater(snap["confidence"], 0.0)

    def test_path_not_validated_by_quic_is_unavailable(self):
        self.step(lambda t: sample(t, validated=False))
        self.assertFalse(self.stats.available)
        self.assertEqual(self.stats.snapshot()["confidence"], 0.0)

    def test_losing_quic_validation_gives_path_down(self):
        self.step(lambda t: sample(t))
        self.assertEqual(self.step(lambda t: sample(t, validated=False)), ["path_down"])

    def test_path_degraded_fires_once_for_lasting_loss(self):
        for _ in range(10):
            self.step(lambda t: sample(t, loss=0.3))
        fired = []
        for _ in range(40):
            fired += self.step(lambda t: sample(t, loss=6.0))
        self.assertEqual(fired, ["path_degraded"])

    def test_path_degraded_not_for_a_short_spike(self):
        # One noisy sample of 10 % moves the smoothed loss to only ~1.5 %, below 2 %.
        # (The smoothing remembers ~8 periods: a single sample above 16 % would stay
        # over the threshold long enough to count as degraded.)
        for _ in range(10):
            self.step(lambda t: sample(t, loss=0.3))
        events = self.step(lambda t: sample(t, loss=10.0))
        for _ in range(20):
            events += self.step(lambda t: sample(t, loss=0.3))
        self.assertEqual(events, [])

    def test_path_degraded_for_lasting_rtt_increase(self):
        for _ in range(12):
            self.step(lambda t: sample(t, rtt=10.0))
        fired = []
        for _ in range(60):
            fired += self.step(lambda t: sample(t, rtt=30.0))
        self.assertEqual(fired, ["path_degraded"])

    def test_path_degraded_silent_while_risk_is_high(self):
        for _ in range(10):
            self.step(lambda t: sample(t, loss=0.3))
        fired = []
        for _ in range(30):
            fired += self.step(lambda t: sample(t, loss=6.0), risk_high=True)
        self.assertEqual(fired, [])                      # maybe an attack, not congestion
        fired += self.step(lambda t: sample(t, loss=6.0), risk_high=False)
        self.assertEqual(fired, ["path_degraded"])       # risk cleared, path still bad

    def test_degraded_can_fire_again_after_recovery(self):
        for _ in range(10):
            self.step(lambda t: sample(t, loss=0.3))
        fired = []
        for loss in (6.0, 0.1, 6.0):
            for _ in range(40):
                fired += self.step(lambda t, l=loss: sample(t, loss=l))
        self.assertEqual(fired, ["path_degraded", "path_degraded"])


class TestMessages(unittest.TestCase):
    def setUp(self):
        self.builder = MessageBuilder()
        self.stats = PathStats(1)
        self.stats.update(sample(T0, rtt=12.4, loss=0.3, bandwidth=84.2), T0)

    def test_path_state_matches_annex_b1(self):
        message = self.builder.path_state(self.stats.snapshot(), T0)
        self.assertEqual(message["msg_type"], "PATH_STATE")
        self.assertEqual(message["msg_id"], "L2-000001")
        self.assertEqual(message["sender"], "L2")
        self.assertEqual(message["ttl_ms"], 1500)                  # 3 periods of 500 ms
        self.assertIsNone(message["in_reply_to"])
        payload = message["payload"]
        self.assertEqual(payload["path_id"], 1)
        self.assertEqual((payload["rtt"], payload["loss"], payload["bandwidth"]), (12.4, 0.3, 84.2))
        self.assertTrue(payload["available"])
        for security_field in ("risk", "severity", "decision"):
            self.assertIsNone(payload[security_field])

    def test_msg_id_counter_only_grows(self):
        ids = [self.builder.path_state(self.stats.snapshot(), T0 + i)["msg_id"] for i in range(3)]
        self.assertEqual(ids, ["L2-000001", "L2-000002", "L2-000003"])

    def test_event_matches_annex_b7(self):
        risk = {"risk": 0.2, "confidence": 0.8}
        message = self.builder.event("path_down", self.stats.snapshot(), "high", risk, T0)
        self.assertEqual(message["msg_type"], "EVENT")
        self.assertIsNone(message["ttl_ms"])
        self.assertEqual(message["payload"]["event"], "path_down")
        self.assertEqual(message["payload"]["context"]["path_state"]["rtt"], 12.4)
        self.assertEqual(message["payload"]["context"]["risk"], risk)

    def test_message_that_breaks_the_schema_is_refused(self):
        snapshot = self.stats.snapshot()
        snapshot["loss"] = 150.0                                   # loss is 0..100 %
        with self.assertRaises(ValidationError):
            self.builder.path_state(snapshot, T0)


class TestSchemaAgainstReport(unittest.TestCase):
    def test_every_example_of_annex_b_validates(self):
        """The 9 example messages of annex B (PATH_STATE, RISK, ..., HEARTBEAT)."""
        import json
        import os
        path = os.path.join(os.path.dirname(__file__), "annex_b_examples.json")
        with open(path, encoding="utf-8") as f:
            examples = json.load(f)
        self.assertEqual(len(examples), 9)
        validator = MessageBuilder().validator
        for message in examples:
            validator.validate(message)

    def test_our_path_state_has_the_same_fields_as_annex_b1(self):
        import json
        import os
        with open(os.path.join(os.path.dirname(__file__), "annex_b_examples.json"),
                  encoding="utf-8") as f:
            b1 = json.load(f)[0]
        stats = PathStats(0)
        stats.update(sample(T0), T0)
        ours = MessageBuilder().path_state(stats.snapshot(), T0)
        self.assertEqual(set(ours), set(b1))                          # same envelope fields
        self.assertEqual(set(ours["payload"]), set(b1["payload"]))    # same payload fields
        self.assertEqual(ours["ttl_ms"], b1["ttl_ms"])                # 1500 ms


class TestParsers(unittest.TestCase):
    def test_ping(self):
        text = "64 bytes from 10.0.1.2: icmp_seq=1 ttl=64 time=30.4 ms"
        self.assertEqual(parse_ping_rtt(text), 30.4)
        self.assertIsNone(parse_ping_rtt("1 packets transmitted, 0 received, 100% packet loss"))

    def test_ovs_statistics(self):
        from agents.l2.sources import parse_ovs_statistics
        text = "{collisions=0, rx_bytes=840, rx_crc_err=0, rx_packets=10, tx_bytes=1008, tx_packets=12}"
        self.assertEqual(parse_ovs_statistics(text), (840, 1008))
        self.assertIsNone(parse_ovs_statistics("ovs-vsctl: no row"))

    def test_ovs_dump_ports(self):
        text = '''OFPST_PORT reply (OF1.3) (xid=0x2): 3 ports
  port  "sA-eth1": rx pkts=10, bytes=840, drop=0, errs=0, frame=0, over=0, crc=0
           tx pkts=12, bytes=1008, drop=0, errs=0, coll=0
           duration=5.2s
  port  "sA-eth2": rx pkts=12, bytes=1008, drop=0, errs=0, frame=0, over=0, crc=0
           tx pkts=10, bytes=840, drop=0, errs=0, coll=0
  port LOCAL: rx pkts=0, bytes=0, drop=0, errs=0, frame=0, over=0, crc=0
           tx pkts=0, bytes=0, drop=0, errs=0, coll=0
'''
        ports = parse_dump_ports(text)
        self.assertEqual(ports["sA-eth1"], (840, 1008))
        self.assertEqual(ports["sA-eth2"], (1008, 840))
        self.assertEqual(ports["LOCAL"], (0, 0))


class FakeLabHost:
    """Stands for common.lab_host: answers like a lab, with scripted values."""
    def __init__(self, use_vsctl=True):
        self.ping_ok = {0: True, 1: True}      # does a ping on this path get an answer?
        self.loss_every = {0: 0, 1: 0}         # if N > 0: every Nth ping is lost
        self.pings = {0: 0, 1: 0}
        self.bytes_on_port = 0                 # rx+tx counter of sA-eth1
        self.use_vsctl = use_vsctl             # False: only the old dump-ports works

    def find_host_pid(self, host):
        return 1234

    def run_in_host(self, host, args, timeout=None):
        src = args[args.index("-I") + 1]
        path_id = 0 if src.startswith("10.0.1.") else 1
        self.pings[path_id] += 1
        every = self.loss_every[path_id]
        lost = (not self.ping_ok[path_id]) or (every and self.pings[path_id] % every == 0)
        if lost:
            return 1, "1 packets transmitted, 0 received, 100% packet loss"
        return 0, "64 bytes from x: icmp_seq=1 ttl=64 time=12.5 ms"

    def run_local(self, args, timeout=None):
        if args[0] == "ovs-vsctl":
            if not self.use_vsctl:
                return 1, "ovs-vsctl: unknown"
            port = args[-2]
            counter = self.bytes_on_port if port == "sA-eth1" else 0
            return 0, "{collisions=0, rx_bytes=%d, rx_packets=1, tx_bytes=0, tx_packets=1}" % counter
        bridge = args[-1]
        counter = self.bytes_on_port if bridge == "sA" else 0
        return 0, ('port  "%s-eth1": rx pkts=1, bytes=%d, drop=0, errs=0\n'
                   '           tx pkts=1, bytes=0, drop=0, errs=0\n' % (bridge, counter))


class TestLabSource(unittest.TestCase):
    def setUp(self):
        from agents.l2.sources import LabSource
        self.host = FakeLabHost()
        self.source = LabSource(config.Settings(), lab_host=self.host)

    def read(self):
        return self.source.read_all([0, 1], T0)

    def test_rtt_and_loss_window(self):
        first = self.read()
        self.assertEqual(first[0].rtt_ms, 12.5)
        self.assertIsNone(first[0].loss_pct)             # too few probes for a percentage
        for _ in range(9):
            last = self.read()
        self.assertEqual(last[0].loss_pct, 0.0)          # 10 probes, none lost
        self.host.ping_ok[0] = False
        lost = self.read()
        self.assertIsNone(lost[0].rtt_ms)                # no answer -> no RTT
        self.assertAlmostEqual(lost[0].loss_pct, 100.0 / 11)   # 1 lost out of 11
        self.assertEqual(lost[1].loss_pct, 0.0)          # path 1 unaffected

    def test_loss_window_is_cleared_after_an_outage(self):
        for _ in range(20):
            self.read()
        self.host.ping_ok[1] = False
        for _ in range(6):                               # outage: more than missed_limit (3)
            during = self.read()
        self.assertGreater(during[1].loss_pct, 20.0)
        self.host.ping_ok[1] = True
        after = self.read()                              # the first answer after the outage
        self.assertEqual(after[1].rtt_ms, 12.5)
        self.assertIsNone(after[1].loss_pct)             # window emptied: no stale 80 % loss
        self.assertEqual(after[0].loss_pct, 0.0)         # the other path keeps its window

    def test_short_glitch_does_not_clear_the_window(self):
        for _ in range(20):
            self.read()
        self.host.ping_ok[1] = False
        self.read()
        self.read()                                      # only 2 lost in a row (< 3)
        self.host.ping_ok[1] = True
        after = self.read()
        self.assertAlmostEqual(after[1].loss_pct, 100.0 * 2 / 23)

    def test_bandwidth_falls_back_to_dump_ports(self):
        source = __import__("agents.l2.sources", fromlist=["LabSource"]).LabSource(
            config.Settings(), lab_host=FakeLabHost(use_vsctl=False))
        clock = {"now": 10.0}
        source.clock = lambda: clock["now"]
        source.lab_host.bytes_on_port = 0
        source.read_all([0, 1], T0)
        clock["now"] = 11.0
        source.lab_host.bytes_on_port = 125_000                 # 1 Mbit in 1 s
        self.assertAlmostEqual(source.read_all([0, 1], T0)[0].bandwidth_mbps, 1.0)

    def test_bandwidth_from_ovs_counters(self):
        clock = {"now": 100.0}
        self.source.clock = lambda: clock["now"]                # fake clock
        self.host.bytes_on_port = 1_000_000
        self.assertIsNone(self.read()[0].bandwidth_mbps)        # first call: no difference yet
        clock["now"] = 101.0                                    # one second later
        self.host.bytes_on_port = 2_250_000                     # +1.25 MB = 10 Mbit
        self.assertAlmostEqual(self.read()[0].bandwidth_mbps, 10.0)


class TestAgentWithSimulatedSource(unittest.TestCase):
    """Whole agent, 65 s of simulated time, no sleeping (fake clock)."""

    def run_agent(self, agent, seconds=65):
        messages = []
        for i in range(int(seconds * 1000 / PERIOD_MS)):
            messages += agent.tick(T0 + i * PERIOD_MS)
        return messages

    def test_default_scenario(self):
        messages = self.run_agent(L2Agent(SimulatedSource()))
        path_states = [m for m in messages if m["msg_type"] == "PATH_STATE"]
        events = [(m["payload"]["path_id"], m["payload"]["event"]) for m in messages
                  if m["msg_type"] == "EVENT"]

        self.assertEqual(len(path_states), 2 * 130)               # 2 paths x 130 periods
        ids = [int(m["msg_id"].split("-")[1]) for m in messages]
        self.assertEqual(ids, list(range(1, len(messages) + 1)))  # strictly increasing

        # incidents of the scenario -> events (path 1 degraded, path 0 down, path 1 stale)
        self.assertEqual(events.count((1, "path_degraded")), 1)
        self.assertEqual(events.count((0, "path_down")), 1)
        self.assertEqual(events.count((1, "path_down")), 1)       # the stale period
        self.assertNotIn((0, "path_degraded"), events)            # path 0 was healthy
        self.assertNotIn((1, "path_down"), events[:events.index((0, "path_down"))])

        # during the outage of path 0: confidence 0 then unavailable, then back
        path0 = [m["payload"] for m in path_states if m["payload"]["path_id"] == 0]
        self.assertEqual(path0[51]["confidence"], 0.0)            # t = 25.5 s
        self.assertFalse(path0[56]["available"])                  # t = 28 s
        self.assertTrue(path0[-1]["available"])                   # recovered at the end

        # the idle path 1 (t = 40..46 s) stays available, confidence falls but is not 0
        path1 = [m["payload"] for m in path_states if m["payload"]["path_id"] == 1]
        self.assertTrue(path1[90]["available"])
        self.assertLess(path1[90]["confidence"], path1[79]["confidence"])
        self.assertGreater(path1[90]["confidence"], 0.0)

    def test_high_risk_silences_path_degraded_until_it_clears(self):
        scenario = [(0, 1000, 1, "degrade")]                      # path 1 bad all the time
        agent = L2Agent(SimulatedSource(scenario))
        high = {"msg_type": "RISK", "timestamp": T0, "ttl_ms": None,
                "payload": {"path_id": 1, "severity": "high", "risk": 0.7, "confidence": 0.8}}
        agent.handle_risk(high)
        first = [m for m in self.run_agent(agent, 20) if m["msg_type"] == "EVENT"]
        self.assertEqual(first, [])
        low = dict(high, payload=dict(high["payload"], severity="low", risk=0.1))
        agent.handle_risk(low)
        later = [m for m in (agent.tick(T0 + 20_000 + i * PERIOD_MS) for i in range(4))
                 for m in m if m["msg_type"] == "EVENT"]
        self.assertEqual([m["payload"]["event"] for m in later], ["path_degraded"])
        # the context of the event carries the last RISK
        self.assertEqual(later[0]["payload"]["context"]["risk"]["risk"], 0.1)

    def test_stale_risk_message_is_ignored(self):
        agent = L2Agent(SimulatedSource())
        agent.handle_risk({"msg_type": "RISK", "timestamp": T0, "ttl_ms": 1500,
                           "payload": {"path_id": None, "severity": "high"}})
        self.assertTrue(agent.risk_is_high(0, T0 + 1000))         # path_id null = all paths
        self.assertTrue(agent.risk_is_high(1, T0 + 1000))
        self.assertFalse(agent.risk_is_high(0, T0 + 2000))        # older than ttl


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class TestBusIntegration(unittest.TestCase):
    """Real ZeroMQ: proxy + L2 agent + a subscriber, all on localhost."""

    def test_messages_cross_the_bus_and_validate(self):
        from agents.l2.l2_agent import run_forever
        from common import bus

        pub_ep = "tcp://127.0.0.1:%d" % free_port()
        sub_ep = "tcp://127.0.0.1:%d" % free_port()
        threading.Thread(target=bus.run_proxy, args=(pub_ep, sub_ep), daemon=True).start()
        time.sleep(0.3)

        listener = bus.make_subscriber(["PATH_STATE", "EVENT"], sub_ep)
        time.sleep(0.5)                                            # let the subscription reach the proxy

        # The agent publishes one RISK-free run of 1.5 s with a 0.1 s period.
        settings = config.Settings(period_s=0.1)
        agent = L2Agent(SimulatedSource(), settings)
        run_forever(agent, duration_s=1.5, use_bus=True, pub_endpoint=pub_ep, sub_endpoint=sub_ep)

        received = []
        while True:
            message = bus.receive(listener, 300)
            if message is None:
                break
            received.append(message)
        listener.close()

        self.assertGreaterEqual(len(received), 20)                 # ~15 periods x 2 paths
        validator = MessageBuilder(settings).validator
        for message in received:
            validator.validate(message)
        self.assertEqual(received[0]["ttl_ms"], 300)               # 3 x 100 ms


class FakeFaults:
    """Same interface as tools.check_l2.LabFaults, acting on the fake lab."""
    def __init__(self, host):
        self.host = host

    def loss(self, path, percent):
        self.host.loss_every[path] = 0 if percent == 0 else int(round(100 / percent))

    def cut(self, path):
        self.host.ping_ok[path] = False

    def restore(self, path):
        self.host.ping_ok[path] = True


class TestCheckScript(unittest.TestCase):
    """The automatic lab check (tools/check_l2.py) against a fake lab, 10x faster."""

    def test_check_script_passes_on_a_fake_lab(self):
        from agents.l2.l2_agent import run_forever
        from common import bus
        from tools.check_l2 import run_checks

        pub_ep = "tcp://127.0.0.1:%d" % free_port()
        sub_ep = "tcp://127.0.0.1:%d" % free_port()
        threading.Thread(target=bus.run_proxy, args=(pub_ep, sub_ep), daemon=True).start()
        time.sleep(0.3)

        host = FakeLabHost()
        settings = config.Settings(period_s=0.05)                # 10x faster than normal
        from agents.l2.sources import LabSource
        agent = L2Agent(LabSource(settings, lab_host=host), settings)
        stop = threading.Event()
        thread = threading.Thread(target=run_forever, daemon=True, kwargs=dict(
            agent=agent, use_bus=True, pub_endpoint=pub_ep, sub_endpoint=sub_ep, stop_event=stop))
        thread.start()

        listener = bus.make_subscriber(["PATH_STATE", "EVENT"], sub_ep)
        time.sleep(0.8)
        try:
            results = run_checks(listener, FakeFaults(host), scale=0.1, show=lambda text: None)
        finally:
            stop.set()
            thread.join(3)
            listener.close()
        failed = [r for r in results if not r[1]]
        self.assertGreaterEqual(len(results), 12)
        self.assertEqual(failed, [])


if __name__ == "__main__":
    unittest.main()
