"""Parameters of the L1 agent (security).

Every number here is a starting value chosen by the sensitivity study
(lambda = 0.5, default thresholds). Change it here, in one place.
"""
import os
from dataclasses import dataclass

# --- Files -----------------------------------------------------------------
REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SCHEMA_PATH = os.path.join(REPO_ROOT, "common", "schema.json")
MODEL_PATH = os.path.join(os.path.dirname(__file__), "model", "l1_model.joblib")

# --- The two paths of the lab (see topo.py) ---------------------------------
PATH_IDS = [0, 1]

# --- Live capture in the Mininet lab (LabSource) ----------------------------
# One switch port per path: the port of sA / sB that faces h2. It carries both
# directions of everything that goes to or comes from the server on that path
# (also traffic from an attacker plugged on the same switch).
# Mininet numbers switch ports in the order of topo.py: sA-eth1 = h1, sA-eth2 = h2.
# Check with:  ip link | grep -E "sA-|sB-"
LAB_IFACES = {0: "sA-eth2", 1: "sB-eth2"}
FLAG_MODE = "binary"        # "binary" or "count": must match the training data (see README)
# Packet merging (offloads): in Mininet, Linux and picoquic often send blocks of
# 10-60 KB that are never cut into real packets. With RESEGMENT, L1 cuts every
# block BIGGER THAN A REAL PACKET CAN BE (MAX_REAL_PAYLOAD, for a 1500-byte MTU)
# into packets of SEGMENT_PAYLOAD bytes (an estimate), spaced SEGMENT_SPACING_S.
# Real packets are never touched, so this is safe with or without the exact fix
# (offloads turned off with ethtool, see README).
RESEGMENT = True
MAX_REAL_PAYLOAD = {17: 1472, 6: 1460}  # largest UDP / TCP payload with a 1500-byte MTU
SEGMENT_PAYLOAD = {17: 1252, 6: 1448}   # UDP: picoquic default packet size; TCP: usual MSS
SEGMENT_SPACING_S = 0.0001              # ~1 packet per 100 microseconds (about 100 Mbit/s)
IDLE_TIMEOUT_S = 5.0        # CICFlowMeter activity timeout
ACTIVE_TIMEOUT_S = 120.0    # CICFlowMeter flow timeout

# --- The 22 flow features used by the model (CICFlowMeter names) -------------
FEATURES = [
    "Flow Packets/s", "Flow Bytes/s", "Fwd Packets/s", "Bwd Packets/s",          # speed
    "Flow Duration", "Total Fwd Packets", "Total Backward Packets",              # volume
    "Total Length of Fwd Packets", "Total Length of Bwd Packets",
    "Down/Up Ratio",                                                             # direction
    "Packet Length Mean", "Packet Length Std", "Max Packet Length",             # packet size
    "Fwd Packet Length Mean", "Bwd Packet Length Mean",
    "Flow IAT Mean", "Flow IAT Std", "Flow IAT Max", "Fwd IAT Mean",             # timing
    "SYN Flag Count", "ACK Flag Count", "RST Flag Count",                        # TCP flags
]

# --- Internal levels of a path, and how they map to the schema --------------
LEVELS = ["keep", "degrade", "standby", "abandon"]
# schema.json allows: prefer / normal / degrade / remove.
# Annex B example: risk 0.62 -> severity "high", decision "degrade",
# so "standby" (0.60-0.80) maps to "degrade" and only "abandon" to "remove".
DECISION_FOR_LEVEL = {"keep": "normal", "degrade": "degrade",
                      "standby": "degrade", "abandon": "remove"}


@dataclass
class Settings:
    # --- Timing ---
    # Report annex C: L1 recomputes every 0.5 s; ttl = 3 periods = 1500 ms (annex B).
    period_s: float = 0.5
    ttl_periods: int = 3

    # --- From flows to p_attack ---
    flow_threshold: float = 0.5   # a flow is "flagged" if its score >= this
    saturation: float = 0.2       # 20 % malicious traffic (bytes or flows) -> p_attack = 1
    min_flows: int = 20           # below this many flows in a window, confidence is reduced

    # --- Single-packet flows (never scored by the model, see flows.py) ---
    # burst_rate new single-packet flows per second on a path -> p_attack = 1
    burst_rate: float = 100.0   # [to calibrate in the lab with normal traffic]

    # --- Risk smoothing: R = R*exp(-lam*dt) + p*(1-exp(-lam*dt)), lam per second ---
    lam: float = 0.5

    # --- Hysteresis thresholds (enter level i+1 at up[i], come back below down[i]) ---
    up: tuple = (0.30, 0.60, 0.80)
    down: tuple = (0.15, 0.40, 0.60)

    # --- Severity carried by RISK messages ---
    severity_medium: float = 0.30
    severity_high: float = 0.60

    # --- EVENT risk_high / risk_cleared (report 5.3, thresholds of example 5.7) ---
    # risk_high above event_high, risk_cleared below event_low (hysteresis).
    # R1 can change both for a limited time (PARAMS_UPDATE, field "seuils").
    event_high: float = 0.40
    event_low: float = 0.25
    min_event_gap_s: float = 5.0

    @property
    def ttl_ms(self):
        return int(round(self.period_s * 1000 * self.ttl_periods))
