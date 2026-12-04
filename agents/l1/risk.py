"""Pure logic of L1, without the model and without the network (easy to test).

1. From the flow scores of one window to ONE number for the path, p_attack.
2. From p_attack to a smoothed risk R(t) (exponential decay of the report).
3. From R(t) to a level with hysteresis, then to severity and decision.
"""
import math

import numpy as np

from agents.l1.config import DECISION_FOR_LEVEL, LEVELS, Settings


def path_probability(flow_scores, flow_bytes, settings):
    """p_attack of a path for one window.

    byte share : part of the bytes coming from flagged flows   (catches floods)
    flow share : part of the flows that are flagged            (catches scans)
    p_attack   = min(1, max(byte share, flow share) / saturation)
    Returns (p_attack, flagged mask).
    """
    scores = np.asarray(flow_scores, dtype=float)
    if scores.size == 0:
        return 0.0, np.zeros(0, dtype=bool)
    flagged = scores >= settings.flow_threshold
    weights = np.asarray(flow_bytes, dtype=float) + 1.0
    byte_share = float(weights[flagged].sum() / weights.sum())
    flow_share = float(flagged.mean())
    return min(1.0, max(byte_share, flow_share) / settings.saturation), flagged


def confidence(p_attack, n_flows, settings):
    """How much to trust the message: low with few flows or when p_attack is near 0.5."""
    if n_flows == 0:
        return 0.0
    return min(1.0, n_flows / settings.min_flows) * abs(2 * p_attack - 1)


class PathRisk:
    """Risk and level of one path. Call update() once per window."""

    def __init__(self, path_id, settings=None):
        self.path_id = path_id
        self.settings = settings or Settings()
        self.risk = 0.0
        self.level = 0
        self.last_ms = None

    def update(self, p_attack, now_ms):
        s = self.settings
        dt = s.period_s if self.last_ms is None else max(0.0, (now_ms - self.last_ms) / 1000.0)
        a = math.exp(-s.lam * dt)
        self.risk = self.risk * a + p_attack * (1 - a)
        self.last_ms = now_ms
        while self.level < 3 and self.risk >= s.up[self.level]:
            self.level += 1
        while self.level > 0 and self.risk < s.down[self.level - 1]:
            self.level -= 1
        return self.risk

    @property
    def level_name(self):
        return LEVELS[self.level]

    @property
    def decision(self):
        return DECISION_FOR_LEVEL[self.level_name]

    @property
    def severity(self):
        if self.risk >= self.settings.severity_high:
            return "high"
        if self.risk >= self.settings.severity_medium:
            return "medium"
        return "low"
