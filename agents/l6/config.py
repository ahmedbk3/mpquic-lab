"""Parameters and switch topology for the L6 agent (SDN execution).

Port numbers are NOT hard-coded: OvsBackend discovers them dynamically via
`ovs-ofctl -O OpenFlow13 show <switch>` using the port names below.
Parameters marked "[to calibrate]" or "[to confirm with the team]" can be
changed here in one place.
"""
import os
from dataclasses import dataclass
from typing import Dict

# --- Files -----------------------------------------------------------------
REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SCHEMA_PATH = os.path.join(REPO_ROOT, "common", "schema.json")

PATH_IDS = [0, 1]


@dataclass(frozen=True)
class PathTopology:
    """Physical switch ports and IPv4 endpoints for one path in topo.py."""
    path_id: int
    switch: str
    h1_port_name: str
    h2_port_name: str
    h1_ip: str
    h2_ip: str


# Derived from topo.py (paths diverge on h1 into subnets 10.0.1.0/24 and 10.0.2.0/24).
DEFAULT_TOPOLOGY: Dict[int, PathTopology] = {
    0: PathTopology(
        path_id=0,
        switch="sA",
        h1_port_name="sA-eth1",
        h2_port_name="sA-eth2",
        h1_ip="10.0.1.1",
        h2_ip="10.0.1.2",
    ),
    1: PathTopology(
        path_id=1,
        switch="sB",
        h1_port_name="sB-eth1",
        h2_port_name="sB-eth2",
        h1_ip="10.0.2.1",
        h2_ip="10.0.2.2",
    ),
}


@dataclass
class Settings:
    # --- OpenFlow rule properties ---
    # Priority > controller/l2_switch.py rules (0 = table-miss, 1 = L2 MAC learning).
    rule_priority: int = 10                      # [to calibrate]

    # --- Staleness ---
    # Used only if a VERDICT arrives with ttl_ms=None (1 decision step = 100 ms).
    default_verdict_ttl_ms: int = 100            # [to calibrate]

    # --- Removed / non-admissible paths ---
    # False (default): delete old L6 rules without dropping traffic so ping and
    # L1/L2 probing continue; True: install explicit drop rules instead.
    block_removed_paths: bool = False            # [to confirm with the team]

    # --- EXEC_REPORT policy ---
    # Report does not specify whether "kept" or stale VERDICT emits EXEC_REPORT;
    # default False = log only, no switch change and no EXEC_REPORT.
    emit_report_on_kept_or_stale: bool = False   # [to calibrate]

    # --- Backend timeouts ---
    ovs_timeout_s: float = 2.0                   # [to calibrate]
