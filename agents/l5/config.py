"""Parameters of the L5 agent (verification / guardrail).

Every threshold, cap, cooldown and capacity parameter is "to calibrate"
during integration with L1, L2, L3, L6 and R1. Change them here, in one place.
"""
import os
from dataclasses import dataclass, field
from typing import Dict, Optional, Tuple

# --- Files -----------------------------------------------------------------
REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SCHEMA_PATH = os.path.join(REPO_ROOT, "common", "schema.json")

# --- Paths and link capacities from topo.py (Mbps) -------------------------
PATH_IDS = [0, 1]

# Link capacities configured in topo.py (L2's bandwidth is measured throughput,
# not link capacity). [to calibrate]
SCENARIO_CAPACITIES: Dict[str, Dict[int, float]] = {
    "dual-fiber": {0: 100.0, 1: 100.0},
    "eth-wifi": {0: 1000.0, 1: 150.0},
    "sat-terr": {0: 50.0, 1: 100.0},
    "cellular": {0: 30.0, 1: 25.0},
    "adsl": {0: 50.0, 1: 10.0},
}


@dataclass
class Settings:
    # --- Timing ---
    # L3 decision step in annex B.1 is 100 ms; VERDICT ttl = 1 decision step.
    verdict_ttl_ms: int = 100                # [to calibrate]

    # --- Security rule (RISK from L1) ---
    high_risk_threshold: float = 0.40        # risk >= threshold -> high-risk [to calibrate]
    max_high_risk_share: int = 20            # max % share of a high-risk path [to calibrate]
    min_high_risk_share: int = 1             # non-zero % floor unless unavailable [to calibrate]

    # --- Stability rule ---
    max_change_points: int = 20              # max % points change per decision [to calibrate]
    min_steps_between_changes: int = 2       # min decision steps between changes [to calibrate]

    # --- Capacity rule & demand ---
    scenario: str = "dual-fiber"             # [to calibrate]
    path_capacities_mbps: Dict[int, float] = field(
        default_factory=lambda: dict(SCENARIO_CAPACITIES["dual-fiber"])
    )                                        # [to calibrate]
    # Total offered traffic demand (Mbps). If None, estimated from sum of fresh
    # L2 PATH_STATE bandwidths (with capacity skipped if total <= 0).
    demand_mbps: Optional[float] = 100.0     # [to calibrate]

    # --- Initial state & parameters ---
    initial_split: Dict[int, int] = field(
        default_factory=lambda: {0: 50, 1: 50}
    )                                        # [to calibrate]
    initial_params_version: int = 1          # [to calibrate]

    # --- Agent disagreement EVENT ---
    disagreement_threshold: int = 3          # consecutive non-approved verdicts [to calibrate]
    severity_agent_disagreement: str = "medium"  # [to calibrate]

    # --- Allowed ranges for PARAMS_UPDATE (from R1) ---
    params_version_min: int = 1              # [to calibrate]
    weight_range: Tuple[float, float] = (0.0, 1.0)      # [to calibrate]
    threshold_range: Tuple[float, float] = (0.0, 1.0)   # [to calibrate]
    lambda_range: Tuple[float, float] = (0.0, 1.0)      # [to calibrate]
