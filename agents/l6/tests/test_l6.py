"""Tests for the L6 agent (OpenFlow rule planner, backends, rollback, EXEC_REPORT).

Run from the repository root:
    python3 -m unittest agents.l6.tests.test_l6 -v
"""
import contextlib
import io
import json
import os
import unittest

from agents.l5.l5_agent import L5Agent
from agents.l6 import config
from agents.l6.backend import FakeBackend, OvsBackend, parse_ofctl_show
from agents.l6.l6_agent import L6Agent, run_demo
from agents.l6.messages import MessageBuilder
from agents.l6.planner import build_target_rules, plan_verdict

T0 = 1_763_472_031_000


def make_adm(pid, decision="normal", ts=T0, ttl_ms=9000, seq=1):
    links = ["h1-sA", "sA-h2"] if pid == 0 else ["h1-sB", "sB-h2"]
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
            "decision": decision, "links": links, "cost": 0.2,
        },
    }


def make_verdict(vid="L5-000001", status="approved", s0=60, s1=40, ts=T0, ttl_ms=100):
    return {
        "schema_version": "1.0",
        "msg_type": "VERDICT",
        "msg_id": vid,
        "sender": "L5",
        "timestamp": ts,
        "ttl_ms": ttl_ms,
        "in_reply_to": "L3-000001",
        "payload": {
            "path_id": None, "rtt": None, "loss": None, "bandwidth": None,
            "risk": None, "confidence": None, "severity": None, "decision": None,
            "status": status, "split": {"0": s0, "1": s1}, "violated_rules": [],
        },
    }


class TestL6PlannerAndBackend(unittest.TestCase):
    def test_target_rules_both_admissible_and_one_removed_and_diff(self):
        s = config.Settings()
        both = build_target_rules({0, 1}, {0: 60, 1: 40}, s)
        self.assertEqual(len(both["sA"]), 2)
        self.assertEqual(len(both["sB"]), 2)
        self.assertEqual(both["sA"][0].action, "output")

        one_removed = build_target_rules({0}, {0: 100, 1: 0}, s)
        self.assertEqual(len(one_removed["sA"]), 2)
        self.assertEqual(len(one_removed["sB"]), 0)

        # With block_removed_paths=True, explicit drop rules are generated for sB
        s_block = config.Settings(block_removed_paths=True)
        blocked = build_target_rules({0}, {0: 100, 1: 0}, s_block)
        self.assertEqual([r.action for r in blocked["sB"]], ["drop", "drop"])

        # Diff between both admissible -> path 1 removed touches ONLY sB
        agent = L6Agent(FakeBackend(), s)
        agent.handle_message(make_adm(0), T0)
        agent.handle_message(make_adm(1), T0)
        agent.handle_message(make_verdict("L5-000001", "approved", 60, 40, T0), T0 + 10)
        kind, plan, _ = plan_verdict(make_verdict("L5-000002", "corrected", 100, 0, T0 + 50),
                                     agent.state, s, now_ms=T0 + 60)
        self.assertEqual(kind, "apply")
        self.assertEqual([sp.switch for sp in plan.switch_plans], ["sB"])

    def test_make_before_break_order_and_barrier_confirmed(self):
        # Set up block_removed_paths=True so transition installs new rules then deletes old
        s = config.Settings(block_removed_paths=True)
        backend = FakeBackend()
        agent = L6Agent(backend, s)
        agent.handle_message(make_adm(0), T0)
        agent.handle_message(make_adm(1), T0)
        r1 = agent.handle_message(make_verdict("L5-000001", "approved", 60, 40, T0), T0 + 10)
        self.assertTrue(r1[0]["payload"]["success"])
        self.assertEqual(r1[0]["payload"]["installed_rules"], ["sA-0x0001", "sB-0x0001"])

        backend.ops.clear()
        r2 = agent.handle_message(make_verdict("L5-000002", "corrected", 100, 0, T0 + 50), T0 + 60)
        self.assertTrue(r2[0]["payload"]["success"])
        # Verify add -> delete -> barrier order on sB
        self.assertEqual(
            [op[0] for op in backend.ops],
            ["add", "delete", "barrier"],
        )
        self.assertEqual(backend.ops[0][:3], ("add", "sB", 2))
        self.assertEqual(backend.ops[1], ("delete", "sB", 1))
        self.assertEqual(backend.ops[2], ("barrier", "sB"))

    def test_partial_failure_rolls_back_to_previous_config(self):
        s = config.Settings(block_removed_paths=True)
        backend = FakeBackend()
        agent = L6Agent(backend, s)
        agent.handle_message(make_adm(0), T0)
        agent.handle_message(make_adm(1), T0)
        agent.handle_message(make_verdict("L5-000001", "approved", 60, 40, T0), T0 + 10)
        prev_sA = list(backend.flows["sA"])
        prev_sB = list(backend.flows["sB"])

        # Now make sB fail on barrier during an update touching sB
        backend.fail_barrier_switches.add("sB")
        reports = agent.handle_message(
            make_verdict("L5-000002", "corrected", 100, 0, T0 + 50), T0 + 60
        )
        self.assertEqual(len(reports), 1)
        self.assertFalse(reports[0]["payload"]["success"])
        # Previous rules must be restored intact on both switches
        self.assertEqual(backend.flows["sA"], prev_sA)
        self.assertEqual(backend.flows["sB"], prev_sB)
        self.assertEqual(reports[0]["payload"]["installed_rules"], ["sA-0x0001", "sB-0x0001"])

    def test_unreachable_and_full_switch_fail_gracefully(self):
        for kwargs in (
            {"unreachable_switches": {"sB"}},
            {"full_switches": {"sB"}},
            {"max_flows_per_switch": {"sB": 1}},
        ):
            backend = FakeBackend(**kwargs)
            agent = L6Agent(backend)
            agent.handle_message(make_adm(0), T0)
            agent.handle_message(make_adm(1), T0)
            reports = agent.handle_message(
                make_verdict("L5-000001", "approved", 60, 40, T0), T0 + 10
            )
            self.assertEqual(len(reports), 1)
            self.assertFalse(reports[0]["payload"]["success"])
            # sA partial install must be rolled back because sB failed
            self.assertEqual(backend.flows.get("sA", []), [])
            self.assertEqual(backend.flows.get("sB", []), [])

    def test_kept_stale_and_duplicate_verdicts_install_nothing(self):
        backend = FakeBackend()
        agent = L6Agent(backend)
        agent.handle_message(make_adm(0), T0)
        agent.handle_message(make_adm(1), T0)

        # kept VERDICT -> nothing installed, no EXEC_REPORT
        self.assertEqual(agent.handle_message(make_verdict("L5-000001", "kept", 50, 50, T0), T0 + 10), [])
        self.assertEqual(backend.ops, [])

        # stale VERDICT (ttl_ms=100 exceeded) -> nothing installed
        self.assertEqual(
            agent.handle_message(make_verdict("L5-000002", "approved", 60, 40, T0, ttl_ms=100), T0 + 500),
            [],
        )
        self.assertEqual(backend.ops, [])

        # valid VERDICT -> installed once; repeating exact same VERDICT -> idempotent
        v3 = make_verdict("L5-000003", "approved", 60, 40, T0 + 600, ttl_ms=100)
        r3 = agent.handle_message(v3, T0 + 610)
        self.assertEqual(len(r3), 1)
        ops_count = len(backend.ops)
        self.assertEqual(agent.handle_message(v3, T0 + 620), [])
        # Even a new VERDICT msg_id with identical logical config produces no switch change
        v4 = make_verdict("L5-000004", "approved", 70, 30, T0 + 700, ttl_ms=100)
        self.assertEqual(agent.handle_message(v4, T0 + 710), [])
        self.assertEqual(len(backend.ops), ops_count)

    def test_exec_report_schema_and_annex_b6_and_l5_reaction(self):
        annex_path = os.path.join(
            os.path.dirname(__file__), "..", "..", "l2", "tests", "annex_b_examples.json"
        )
        with open(annex_path, encoding="utf-8") as f:
            b6 = next(m for m in json.load(f) if m["msg_type"] == "EXEC_REPORT")
        ours = MessageBuilder().exec_report("L5-004410", True, ["sA-0x0001", "sB-0x0001"], T0)
        self.assertEqual(set(ours), set(b6))
        self.assertEqual(set(ours["payload"]), set(b6["payload"]))
        self.assertEqual(ours["in_reply_to"], "L5-004410")

        # Verify L5 reaction to EXEC_REPORT success=false
        l5 = L5Agent()
        failed_report = MessageBuilder().exec_report("L5-000001", False, [], T0)
        with self.assertLogs("L5", level="WARNING") as cm:
            out = l5.handle_message(failed_report, now_ms=T0 + 5)
        self.assertEqual(out, [])
        self.assertEqual(l5.state.last_exec_report, failed_report)
        self.assertTrue(any("EXEC_REPORT failed" in line for line in cm.output))

    def test_determinism_and_ovs_port_parser(self):
        show_text = """OFPT_FEATURES_REPLY (OF1.3) (xid=0x2): dpid:0000000000000001
OFPST_PORT_DESC reply (OF1.3) (xid=0x3):
 1(sA-eth1): addr:aa:bb:cc:dd:ee:01
     config:     0
 2(sA-eth2): addr:aa:bb:cc:dd:ee:02
     config:     0
 LOCAL(sA): addr:aa:bb:cc:dd:ee:ff
"""
        self.assertEqual(parse_ofctl_show(show_text), {"sA-eth1": 1, "sA-eth2": 2})

        # Same inputs -> identical rules
        s = config.Settings()
        st1 = L6Agent(FakeBackend(), s)
        st2 = L6Agent(FakeBackend(), s)
        for ag in (st1, st2):
            ag.handle_message(make_adm(0), T0)
            ag.handle_message(make_adm(1), T0)
        _, p1, _ = plan_verdict(make_verdict(), st1.state, s, T0 + 10)
        _, p2, _ = plan_verdict(make_verdict(), st2.state, s, T0 + 10)
        self.assertEqual(p1.target_rules, p2.target_rules)

        # Fake runner test for OvsBackend
        calls = []

        def fake_runner(args, stdin_text):
            calls.append((args, stdin_text))
            if "show" in args:
                return show_text
            return ""

        ovs = OvsBackend(runner=fake_runner)
        ovs.add_flows("sA", p1.target_rules["sA"], 1)
        self.assertIn("--bundle", calls[1][0])
        self.assertIn("in_port=1,nw_src=10.0.1.1,nw_dst=10.0.1.2,actions=output:2", calls[1][1])

        with contextlib.redirect_stdout(io.StringIO()):
            msgs = run_demo(s)
        validator = MessageBuilder(s).validator
        for m in msgs:
            validator.validate(m)


if __name__ == "__main__":
    unittest.main()
