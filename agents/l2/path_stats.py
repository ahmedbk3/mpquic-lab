"""Per-path statistics of L2: smoothing, jitter, availability, confidence.

This file is PURE LOGIC: no network, no clock, no ZeroMQ.  Everything it needs
is given as arguments, so it can be tested with made-up numbers.

One PathStats object follows ONE path.  Once per measurement period, call
    events = stats.update(sample, now_ms, risk_high)
then read stats.snapshot() to build the PATH_STATE message.
"""
from dataclasses import dataclass
from typing import List, Optional

from agents.l2.config import Settings


@dataclass
class Sample:
    """One raw measurement of one path, given by a source (sources.py).

    A field set to None means "not measured this time".
    """
    path_id: int
    timestamp_ms: int                        # when the measurement was made
    rtt_ms: Optional[float] = None
    loss_pct: Optional[float] = None         # 0 to 100
    bandwidth_mbps: Optional[float] = None
    validated: bool = True                   # path validated by QUIC (PATH_CHALLENGE done)
    idle: bool = False                       # path has no traffic: no RTT is expected


def smooth(old, new, alpha):
    """Exponential moving average: (1 - alpha) * old + alpha * new.

    With alpha = 1/8 this is the 7/8 - 1/8 rule used by QUIC for the RTT.
    """
    if new is None:
        return old          # nothing new: keep the old value
    if old is None:
        return new          # first value: start from it
    return (1.0 - alpha) * old + alpha * new


class PathStats:
    def __init__(self, path_id, settings=None):
        self.path_id = path_id
        self.settings = settings or Settings()
        self._reset_measurements()
        self.available = False     # not usable until QUIC has validated it (report 3.1)
        self.validated = False
        self.was_down = False      # True after a path_down, until measurements resume
        self.missed = 0            # consecutive periods without measurement
        self.idle_periods = 0      # consecutive periods without traffic

    def _reset_measurements(self):
        """Forget everything measured: used at start and when a path comes back."""
        self.rtt = None            # smoothed values
        self.jitter = None
        self.loss = None
        self.bandwidth = None
        self.last_rtt = None       # last RAW rtt, needed for the jitter
        self.n_samples = 0         # measurements since the path was (re)activated
        self.rtt_ref = None        # lowest smoothed RTT seen: "normal" RTT of the path
        self.bad_count = 0         # consecutive periods above a degradation threshold
        self.good_count = 0        # consecutive periods below the thresholds
        self.degraded = False
        self.was_down = False

    # ------------------------------------------------------------------
    def update(self, sample: Optional[Sample], now_ms: int, risk_high: bool = False) -> List[str]:
        """Process one measurement period. Returns the events to emit
        (a list containing "path_down" and/or "path_degraded")."""
        s = self.settings
        events = []
        was_available = self.available

        # 1. What did we receive?
        # A sample older than the PATH_STATE validity is treated as NO data
        # (report 5.1: "une donnée trop ancienne est traitée comme une absence").
        fresh = sample is not None and (now_ms - sample.timestamp_ms) <= s.ttl_ms
        if fresh:
            self.validated = sample.validated
        has_rtt = fresh and sample.rtt_ms is not None
        is_idle = fresh and (not has_rtt) and sample.idle

        # 2. A path that comes back after an outage starts from scratch:
        # old smoothed values are obsolete, and confidence must be low again.
        if has_rtt and self.was_down:
            self._reset_measurements()

        # 3. Counters
        if has_rtt:
            self.missed = 0
            self.idle_periods = 0
            if self.validated:
                self.n_samples += 1
        elif is_idle:                       # no traffic: not a failure
            self.missed = 0
            self.idle_periods += 1
        else:                               # no data, or too old
            self.missed += 1
            self.idle_periods = 0

        # 4. Smoothing
        if has_rtt:
            # jitter = difference between two successive RAW rtt
            jitter_sample = 0.0 if self.last_rtt is None else abs(sample.rtt_ms - self.last_rtt)
            self.jitter = smooth(self.jitter, jitter_sample, s.alpha)
            self.rtt = smooth(self.rtt, sample.rtt_ms, s.alpha)
            self.last_rtt = sample.rtt_ms
        if fresh:
            self.loss = smooth(self.loss, sample.loss_pct, s.alpha)
            self.bandwidth = smooth(self.bandwidth, sample.bandwidth_mbps, s.alpha)

        # 5. Availability (report 3.1 and 4.2, step 4)
        if not self.validated:
            self.available = False
        elif self.missed >= s.missed_limit:
            self.available = False
        elif has_rtt or is_idle:
            self.available = True           # measurements are back: available again
        # (otherwise: 1 or 2 missed periods, keep the previous state)

        if was_available and not self.available:
            self.was_down = True
            events.append("path_down")

        # 6. Degradation (congestion or bad link), only for an available path
        if self.n_samples >= s.warmup_samples and self.rtt is not None:
            self.rtt_ref = self.rtt if self.rtt_ref is None else min(self.rtt_ref, self.rtt)

        if not self.available:
            self.bad_count = 0
            self.good_count = 0
            self.degraded = False
        elif self._looks_degraded():
            self.bad_count += 1
            self.good_count = 0
        else:
            self.good_count += 1
            self.bad_count = 0

        if not self.degraded and self.bad_count >= s.degraded_periods and not risk_high:
            # "sans risque élevé": if L1 says the risk is high, this may be an
            # attack and not congestion, so we stay silent (report 4.2 step 6).
            self.degraded = True
            events.append("path_degraded")
        elif self.degraded and self.good_count >= s.degraded_periods:
            self.degraded = False           # healthy again: the event can fire again

        return events

    def _looks_degraded(self):
        s = self.settings
        if self.loss is not None and self.loss > s.loss_degraded_pct:
            return True
        # The RTT threshold is RELATIVE to the path's own normal RTT, because
        # the lab scenarios go from 4 ms (dual-fiber) to 360 ms (sat-terr, path 1).
        if self.rtt is not None and self.rtt_ref is not None \
                and self.rtt > s.rtt_degraded_factor * self.rtt_ref:
            return True
        return False

    # ------------------------------------------------------------------
    def confidence(self):
        """Confidence in the values, from 0 to 1 (report 3.1 and 4.2, step 5).

        * unavailable path, or missing/stale data -> 0
        * path just activated: grows with the number of samples, 1.0 after `warmup_samples`
        * path without traffic: slowly falls (we keep the last smoothed values)
        """
        s = self.settings
        if not self.available or self.missed > 0 or self.n_samples == 0:
            return 0.0
        warmup = min(1.0, self.n_samples / float(s.warmup_samples))
        freshness = max(0.0, 1.0 - self.idle_periods / float(s.idle_decay_periods))
        return warmup * freshness

    def snapshot(self):
        """The values to publish in PATH_STATE (None = never measured)."""
        def r(value, digits=2):
            return None if value is None else round(value, digits)
        return {
            "path_id": self.path_id,
            "rtt": r(self.rtt),
            "jitter": r(self.jitter),
            "loss": r(self.loss),
            "bandwidth": r(self.bandwidth),
            "confidence": round(self.confidence(), 2),
            "available": self.available,
        }
