"""Parameters of the L3 agent (risk-aware multipath scheduler).

Every cadence, cost weight, floor share and anti-oscillation threshold is marked
"[to calibrate]" so it can be tuned in one place.
"""
import os
from dataclasses import dataclass, field
from typing import Dict, Tuple

from common.cost import DEFAULT_LOSS_REF_PCT, DEFAULT_RTT_REF_MS, DEFAULT_WEIGHTS

# --- Files -----------------------------------------------------------------
REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SCHEMA_PATH = os.path.join(REPO_ROOT, "common", "schema.json")

# --- Paths and link capacities from topo.py (Mbps) -------------------------
PATH_IDS = [0, 1]

SCENARIO_CAPACITIES: Dict[str, Dict[int, float]] = {
    "dual-fiber": {0: 100.0, 1: 100.0},
    "eth-wifi": {0: 1000.0, 1: 150.0},
    "sat-terr": {0: 50.0, 1: 100.0},
    "cellular": {0: 30.0, 1: 25.0},
    "adsl": {0: 50.0, 1: 10.0},
}


@dataclass
class Settings:
    # --- Decision cadence ---
    # Annex B.1 / B.4: L3 proposes every ~100 ms; PROPOSAL ttl_ms = 1 decision step.
    step_s: float = 0.1                          # [to calibrate]

    # --- Scenario & link capacities ---
    scenario: str = "dual-fiber"                 # [to calibrate]
    path_capacities_mbps: Dict[int, float] = field(
        default_factory=lambda: dict(SCENARIO_CAPACITIES["dual-fiber"])
    )                                            # [to calibrate]

    # --- Shared cost weights & normalization (common/cost.py) ---
    cost_weights: Dict[str, float] = field(
        default_factory=lambda: dict(DEFAULT_WEIGHTS)
    )                                            # [to calibrate]
    rtt_ref_ms: float = DEFAULT_RTT_REF_MS       # [to calibrate]
    loss_ref_pct: float = DEFAULT_LOSS_REF_PCT   # [to calibrate]
    missing_metric_value: float = 0.0            # [to calibrate]
    cost_epsilon: float = 0.03                   # inverse-cost smoothing [to calibrate]

    # --- Risk floor / cap (aligned with agents/l5/config.py: [1, 20]) ---
    high_risk_threshold: float = 0.40            # matches L5 high_risk_threshold [to calibrate]
    high_risk_floor_share: int = 10              # non-zero floor share (%) [to calibrate]
    high_risk_cap_share: int = 20                # matches L5 max_high_risk_share [to calibrate]

    # --- Anti-oscillation (3 guards) ---
    max_change_points: int = 10                  # max % points per decision step [to calibrate]
    min_change_interval_ms: int = 200            # min delay between important changes [to calibrate]
    important_change_points: int = 5             # delta >= this counts as important [to calibrate]

    # Hysteresis for entering/leaving "degrade" and switching "prefer"
    enter_degrade_risk: float = 0.30             # matches L1 up[0] [to calibrate]
    leave_degrade_risk: float = 0.15             # matches L1 down[0] [to calibrate]
    enter_degrade_cost: float = 0.45             # [to calibrate]
    leave_degrade_cost: float = 0.30             # [to calibrate]
    prefer_hysteresis_margin: float = 0.05       # cost gap to switch "prefer" [to calibrate]

    # --- Initial state & parameters ---
    initial_split: Dict[int, int] = field(
        default_factory=lambda: {0: 50, 1: 50}
    )                                            # [to calibrate]
    initial_params_version: int = 1              # [to calibrate]
    weight_range: Tuple[float, float] = (0.0, 1.0)  # [to calibrate]
    severity_no_path: str = "high"               # [to calibrate]

    @property
    def ttl_ms(self) -> int:
        return int(round(self.step_s * 1000))
