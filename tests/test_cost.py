"""Tests for the shared common/cost.py module.

Run from the repository root:
    python3 -m unittest tests.test_cost -v
"""
import unittest

from common.cost import (
    CostConfig,
    link_cost,
    normalize_metrics,
    path_cost,
    path_cost_from_messages,
)


class TestCost(unittest.TestCase):
    def test_values_normalized_and_bounded_in_zero_one(self):
        norm = normalize_metrics(
            rtt_ms=10_000.0, loss_pct=100.0, bandwidth_mbps=500.0,
            capacity_mbps=100.0, risk=1.5,
        )
        for v in norm.values():
            self.assertGreaterEqual(v, 0.0)
            self.assertLessEqual(v, 1.0)

        c_low = link_cost(rtt_ms=0.0, loss_pct=0.0, bandwidth_mbps=0.0, capacity_mbps=100.0, risk=0.0)
        c_high = link_cost(rtt_ms=10_000.0, loss_pct=100.0, bandwidth_mbps=500.0, capacity_mbps=100.0, risk=1.0)
        self.assertGreaterEqual(c_low, 0.0)
        self.assertLessEqual(c_high, 1.0)
        self.assertEqual(c_low, 0.0)
        self.assertEqual(c_high, 1.0)

    def test_lower_delay_loss_risk_gives_lower_cost(self):
        base = link_cost(rtt_ms=10.0, loss_pct=0.5, bandwidth_mbps=20.0, capacity_mbps=100.0, risk=0.1)
        higher_delay = link_cost(rtt_ms=30.0, loss_pct=0.5, bandwidth_mbps=20.0, capacity_mbps=100.0, risk=0.1)
        higher_loss = link_cost(rtt_ms=10.0, loss_pct=1.5, bandwidth_mbps=20.0, capacity_mbps=100.0, risk=0.1)
        higher_risk = link_cost(rtt_ms=10.0, loss_pct=0.5, bandwidth_mbps=20.0, capacity_mbps=100.0, risk=0.7)

        self.assertLess(base, higher_delay)
        self.assertLess(base, higher_loss)
        self.assertLess(base, higher_risk)

    def test_weights_change_ranking(self):
        # Path A: slower delay/loss, zero risk
        ps_a = {"rtt": 35.0, "loss": 1.5, "bandwidth": 30.0}
        rk_a = {"risk": 0.0}
        # Path B: fast delay/loss, higher risk
        ps_b = {"rtt": 5.0, "loss": 0.1, "bandwidth": 30.0}
        rk_b = {"risk": 0.7}

        perf_cfg = CostConfig(weights={"delay": 0.50, "loss": 0.35, "bandwidth": 0.05, "risk": 0.10})
        sec_cfg = CostConfig(weights={"delay": 0.10, "loss": 0.10, "bandwidth": 0.05, "risk": 0.75})

        cost_a_perf = path_cost_from_messages(ps_a, rk_a, 100.0, cfg=perf_cfg)
        cost_b_perf = path_cost_from_messages(ps_b, rk_b, 100.0, cfg=perf_cfg)
        self.assertLess(cost_b_perf, cost_a_perf)  # performance weights prefer B

        cost_a_sec = path_cost_from_messages(ps_a, rk_a, 100.0, cfg=sec_cfg)
        cost_b_sec = path_cost_from_messages(ps_b, rk_b, 100.0, cfg=sec_cfg)
        self.assertLess(cost_a_sec, cost_b_sec)    # security weights prefer A

    def test_unshaped_switch_to_h2_link_has_zero_cost(self):
        c_unshaped = link_cost(rtt_ms=100.0, loss_pct=5.0, shaped=False)
        self.assertEqual(c_unshaped, 0.0)
        p = path_cost([
            {"shaped": True, "rtt_ms": 12.0, "loss_pct": 0.2, "bandwidth_mbps": 50.0, "capacity_mbps": 100.0, "risk": 0.1},
            {"shaped": False, "rtt_ms": 999.0, "loss_pct": 99.0},
        ])
        single = link_cost(rtt_ms=12.0, loss_pct=0.2, bandwidth_mbps=50.0, capacity_mbps=100.0, risk=0.1)
        self.assertAlmostEqual(p, single, places=6)


if __name__ == "__main__":
    unittest.main()
