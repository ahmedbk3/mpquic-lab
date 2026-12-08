"""Parameters of R1 and of its relay (report chapter 5).

Where each value comes from:
    [report]  given by the report (annex B.8, example 5.7)
    [agents]  default value already used by the local agents
    [calib]   the report says "to calibrate": starting value chosen here
    [added]   not mentioned by the report: to be agreed with the team
"""
import os
from dataclasses import dataclass

from agents.l1 import config as l1_config
from agents.l5 import config as l5_config
from common.cost import DEFAULT_WEIGHTS

# --- Files -----------------------------------------------------------------
REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SCHEMA_PATH = os.path.join(REPO_ROOT, "common", "schema.json")

# --- Channel between the relay and R1 (DEALER / ROUTER, report 5.2) --------
R1_LISTEN = "tcp://127.0.0.1:5557"     # use tcp://0.0.0.0:5557 on a separate host
R1_CONNECT = "tcp://127.0.0.1:5557"

# --- Default values of the adjustable parameters (table 5.5) ---------------
DEFAULT_SEUILS = {"haut": l5_config.Settings().high_risk_threshold,   # [agents] 0.40
                  "bas": l1_config.Settings().event_low}             # [report] 0.25
DEFAULT_LAMBDA = l1_config.Settings().lam                            # [agents] 0.5

# --- The weight sets R1 chooses from ----------------------------------------
WEIGHTS = {
    "default": dict(DEFAULT_WEIGHTS),                                       # [agents]
    # attack: the weight of the risk goes up
    "attack": {"delay": 0.30, "loss": 0.20, "bandwidth": 0.15, "risk": 0.35},   # [report] B.8
    # degradation without attack: the quality weights go up
    "degraded": {"delay": 0.45, "loss": 0.40, "bandwidth": 0.05, "risk": 0.10},  # [calib]
    # L5 keeps refusing for capacity: penalise loaded paths more
    "capacity": {"delay": 0.40, "loss": 0.25, "bandwidth": 0.25, "risk": 0.10},  # [added]
}

# --- Speed of forgetting of the risk (lambda) --------------------------------
LAMBDA_SLOW = 0.2        # attack (annex B.8)                           [report]
LAMBDA_FAST = 0.8        # restore after a false alarm                  [calib]

# --- Allowed ranges: an update outside them is rejected (5.4) ----------------
LIMITS = {
    "weight": (0.05, 0.60),        # [calib]
    "weight_change": 0.20,         # max distance from the default weight [calib]
    "haut": (0.30, 0.70),          # [calib]
    "bas": (0.10, 0.40),           # [calib]
    "lambda": (0.10, 1.00),        # [calib]
}


@dataclass
class Settings:
    """R1 itself."""
    ttl_ms: int = 2000             # validity of every PARAMS_UPDATE      [report] B.8
    window_ms: int = 100           # aggregation window of the relay      [calib]
    t_r1_ms: int = 600             # longest wait for an answer of R1     [calib]
    forget_after_ms: int = 4000    # condition not renewed: forgotten     [added]
    false_alarm_ms: int = 4000     # alarm shorter than this: false alarm [added]
    false_alarm_memory_ms: int = 60000   # how long it is remembered      [added]

    @property
    def event_validity_ms(self):
        """Table 5.3: an EVENT is valid for the window + T_R1."""
        return self.window_ms + self.t_r1_ms


@dataclass
class RelaySettings(Settings):
    """The relay (a local module, not a decision agent)."""
    attempts: int = 2              # tries of one call, inside T_R1       [calib]
    min_gap_ms: int = 1000         # anti-repetition per type and path    [calib]
    probe_period_ms: int = 1000    # HEARTBEAT period                     [calib]
    probe_misses: int = 3          # unanswered probes -> degraded        [calib]
    t_slow_ms: int = 300           # T_lent                               [calib]
    slow_count: int = 3            # m: slow answers in a row -> degraded [calib]
    silence_floor_ms: int = 2000   # never call an agent silent sooner    [added]
    tick_s: float = 0.02           # main loop                            [added]

    @property
    def attempt_timeout_ms(self):
        return self.t_r1_ms // self.attempts
