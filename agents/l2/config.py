"""Parameters of the L2 agent (task S10).

The report says (sections 3.1, 4.2, 5.3 and annex C) that the period, the
smoothing, the unavailability threshold and the path_degraded thresholds are
"to calibrate" during implementation.  Every number in `Settings` is therefore
a STARTING VALUE: change it here, in one place.
"""
import os
from dataclasses import dataclass

# --- Files -----------------------------------------------------------------
REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SCHEMA_PATH = os.path.join(REPO_ROOT, "common", "schema.json")

# --- The two paths of the lab (see topo.py) ---------------------------------
PATH_IDS = [0, 1]
PROBE_HOST = "h1"   # the probes (ping) are sent from h1
# (address on h1, address on h2), same as PATHS in topo.py
PATH_ADDRESSES = {0: ("10.0.1.1", "10.0.1.2"), 1: ("10.0.2.1", "10.0.2.2")}
# interface of h1 used by each path
H1_INTERFACES = {0: "h1-eth0", 1: "h1-eth1"}
# Open vSwitch bridge of each path, and its port that faces h1.
# ASSUMPTION: Mininet names the ports sA-eth1 (towards h1) and sA-eth2 (towards h2).
# Check with:  ovs-ofctl -O OpenFlow13 show sA
OVS_BRIDGES = {0: "sA", 1: "sB"}
OVS_H1_PORTS = {0: "sA-eth1", 1: "sB-eth1"}


@dataclass
class Settings:
    # --- Timing ---
    # Report annex C: L1 recomputes every 0.5 s, and the example PATH_STATE of
    # annex B.1 has ttl_ms=1500 = 3 x 500 ms.  So 0.5 s is the coherent start.
    # [to calibrate with the owners of L1 and L3]
    period_s: float = 0.5
    ttl_periods: int = 3        # report 5.1: PATH_STATE is valid for 3 periods

    # --- Smoothing ---
    # new = (1 - alpha) * old + alpha * sample  ->  7/8 and 1/8 as in the QUIC RFC
    alpha: float = 1.0 / 8.0

    # --- Availability ---
    missed_limit: int = 3       # periods without measurement before "unavailable" [to calibrate]

    # --- Confidence ---
    warmup_samples: int = 10    # confidence reaches 1.0 after this many samples [to calibrate]
    idle_decay_periods: int = 20  # idle path: confidence falls to 0 after this many periods

    # --- path_degraded ---
    loss_degraded_pct: float = 2.0       # smoothed loss above this is "bad" [to calibrate]
    rtt_degraded_factor: float = 1.5     # smoothed RTT above factor x reference RTT is "bad"
    degraded_periods: int = 4            # consecutive bad periods before the event [to calibrate]
    min_event_gap_s: float = 5.0         # anti-repetition (report 5.3) [to calibrate]

    # --- Severity put in the EVENT messages ---
    # The report does not say which severity L2 events carry: ASSUMPTION, ask the team.
    severity_path_down: str = "high"
    severity_path_degraded: str = "medium"

    # --- Lab source only ---
    # Loss % = lost probes / last N probes.  With N = 50 one lost probe is 2 %, which
    # is NOT above the 2 % threshold: a single lost ping never triggers path_degraded.
    # (N = 20 would give 5 % for ONE lost ping.)  Detection is slower with a big N.
    loss_window: int = 50       # [to calibrate]
    loss_min_probes: int = 10   # do not report a loss % before this many probes

    @property
    def ttl_ms(self):
        return int(round(self.period_s * 1000 * self.ttl_periods))
