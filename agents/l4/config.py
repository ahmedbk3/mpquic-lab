"""Parameters and static topology for the L4 agent (admissible paths).

All thresholds, weights, k and periodic republish intervals are marked
"[to calibrate]" so they can be tuned in one place.
"""
import os
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from common.cost import DEFAULT_LOSS_REF_PCT, DEFAULT_RTT_REF_MS, DEFAULT_WEIGHTS

# --- Files -----------------------------------------------------------------
REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SCHEMA_PATH = os.path.join(REPO_ROOT, "common", "schema.json")

# --- Topology derived from topo.py -----------------------------------------
SRC_HOST = "h1"
DST_HOST = "h2"
PATH_IDS = [0, 1]

# Link capacities configured in topo.py (Mbps). [to calibrate]
SCENARIO_CAPACITIES: Dict[str, Dict[int, float]] = {
    "dual-fiber": {0: 100.0, 1: 100.0},
    "eth-wifi": {0: 1000.0, 1: 150.0},
    "sat-terr": {0: 50.0, 1: 100.0},
    "cellular": {0: 30.0, 1: 25.0},
    "adsl": {0: 50.0, 1: 10.0},
}


@dataclass(frozen=True)
class LinkSpec:
    """One undirected physical link in the testbed topology."""
    name: str
    u: str
    v: str
    path_id: Optional[int] = None
    shaped: bool = True


# Static topology from topo.py: only h1-sA and h1-sB are shaped.
DEFAULT_LINKS: Tuple[LinkSpec, ...] = (
    LinkSpec(name="h1-sA", u="h1", v="sA", path_id=0, shaped=True),
    LinkSpec(name="sA-h2", u="sA", v="h2", path_id=0, shaped=False),
    LinkSpec(name="h1-sB", u="h1", v="sB", path_id=1, shaped=True),
    LinkSpec(name="sB-h2", u="sB", v="h2", path_id=1, shaped=False),
)

DEFAULT_PATH_ROUTES: Dict[int, List[str]] = {
    0: ["h1-sA", "sA-h2"],
    1: ["h1-sB", "sB-h2"],
}


@dataclass
class Settings:
    # --- Graph computation ---
    k_paths: int = 4                             # max candidate paths from k-shortest [to calibrate]
    risk_exclusion_threshold: float = 0.80       # exclude path if risk > threshold [to calibrate]
    high_risk_threshold: float = 0.40            # mark decision="degrade" if risk >= threshold [to calibrate]

    # --- Scenario & link capacities ---
    scenario: str = "dual-fiber"                 # [to calibrate]
    path_capacities_mbps: Dict[int, float] = field(
        default_factory=lambda: dict(SCENARIO_CAPACITIES["dual-fiber"])
    )                                            # [to calibrate]

    # --- Shared cost weights & normalization ---
    cost_weights: Dict[str, float] = field(
        default_factory=lambda: dict(DEFAULT_WEIGHTS)
    )                                            # [to calibrate]
    rtt_ref_ms: float = DEFAULT_RTT_REF_MS       # [to calibrate]
    loss_ref_pct: float = DEFAULT_LOSS_REF_PCT   # [to calibrate]
    missing_metric_value: float = 0.0            # [to calibrate]

    # --- Republishing & TTL (ZeroMQ slow-joiner mitigation) ---
    # Re-publish current ADMISSIBLE_PATHS without recomputing so late subscribers
    # receive them; ttl_ms = 3 * republish_period_s so L3 detects L4 outage.
    republish_period_s: float = 3.0              # [to calibrate]
    ttl_ms: Optional[int] = 9000                 # [to calibrate]

    # --- Parameters / events ---
    initial_params_version: int = 1              # [to calibrate]
    weight_range: Tuple[float, float] = (0.0, 1.0)  # [to calibrate]
    severity_topology_change: str = "medium"     # [to calibrate]
