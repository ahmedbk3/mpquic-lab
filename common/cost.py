"""Shared link and path cost calculation used by L3 and L4.

This module is PURE LOGIC: no ZeroMQ, no clock reads, no network/file I/O.

Each link metric is normalized into [0, 1] and combined as a weighted sum:
    link_cost = sum_k (w_k * norm_k) / sum_k (w_k)   in [0, 1]

Path cost is the sum of its link costs. Because L2 measures RTT/loss/bandwidth
per path and L1 estimates risk per path (and topo.py only shapes the h1-switch
link while switch-h2 is unshaped), a path's measurements are attributed to its
shaped h1-switch link, and the unshaped switch-h2 link is given cost 0.0.
"""
import math
from dataclasses import dataclass, field
from typing import Dict, Iterable, Mapping, Optional, Tuple

CRITERIA = ("delay", "loss", "bandwidth", "risk")

# Default weights favor performance (delay + loss + bandwidth = 0.85, risk = 0.15).
# R1 can later raise the risk weight via PARAMS_UPDATE. [to calibrate]
DEFAULT_WEIGHTS: Dict[str, float] = {
    "delay": 0.50,
    "loss": 0.30,
    "bandwidth": 0.05,
    "risk": 0.15,
}

# Normalization reference scales (clamped to [0, 1]). [to calibrate]
DEFAULT_RTT_REF_MS = 40.0
DEFAULT_LOSS_REF_PCT = 2.0


@dataclass(frozen=True)
class CostConfig:
    """Weights and normalization parameters for link/path cost computation."""
    weights: Dict[str, float] = field(default_factory=lambda: dict(DEFAULT_WEIGHTS))  # [to calibrate]
    rtt_ref_ms: float = DEFAULT_RTT_REF_MS        # [to calibrate]
    loss_ref_pct: float = DEFAULT_LOSS_REF_PCT    # [to calibrate]
    missing_metric_value: float = 0.0             # [to calibrate]


def _clamp01(value: float) -> float:
    if value <= 0.0:
        return 0.0
    if value >= 1.0:
        return 1.0
    return float(value)


def _is_finite(val) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(val)


def normalize_metrics(
    rtt_ms: Optional[float] = None,
    loss_pct: Optional[float] = None,
    bandwidth_mbps: Optional[float] = None,
    capacity_mbps: Optional[float] = None,
    risk: Optional[float] = None,
    cfg: Optional[CostConfig] = None,
) -> Dict[str, float]:
    """Normalize delay, loss, bandwidth utilization and risk into [0, 1]."""
    c = cfg or CostConfig()
    fallback = _clamp01(c.missing_metric_value)

    if _is_finite(rtt_ms) and c.rtt_ref_ms > 0:
        delay_n = _clamp01(float(rtt_ms) / float(c.rtt_ref_ms))
    else:
        delay_n = fallback

    if _is_finite(loss_pct) and c.loss_ref_pct > 0:
        loss_n = _clamp01(float(loss_pct) / float(c.loss_ref_pct))
    else:
        loss_n = fallback

    if _is_finite(bandwidth_mbps) and _is_finite(capacity_mbps) and float(capacity_mbps) > 0:
        bw_n = _clamp01(float(bandwidth_mbps) / float(capacity_mbps))
    else:
        bw_n = fallback

    if _is_finite(risk):
        risk_n = _clamp01(float(risk))
    else:
        risk_n = 0.0

    return {
        "delay": delay_n,
        "loss": loss_n,
        "bandwidth": bw_n,
        "risk": risk_n,
    }


def link_cost(
    rtt_ms: Optional[float] = None,
    loss_pct: Optional[float] = None,
    bandwidth_mbps: Optional[float] = None,
    capacity_mbps: Optional[float] = None,
    risk: Optional[float] = None,
    cfg: Optional[CostConfig] = None,
    shaped: bool = True,
) -> float:
    """Return weighted normalized cost in [0, 1] for one link (0.0 if unshaped)."""
    if not shaped:
        return 0.0
    c = cfg or CostConfig()
    norm = normalize_metrics(
        rtt_ms=rtt_ms,
        loss_pct=loss_pct,
        bandwidth_mbps=bandwidth_mbps,
        capacity_mbps=capacity_mbps,
        risk=risk,
        cfg=c,
    )
    total_w = sum(max(0.0, float(c.weights.get(k, 0.0))) for k in CRITERIA)
    if total_w <= 0.0:
        return 0.0
    raw = sum(max(0.0, float(c.weights.get(k, 0.0))) * norm[k] for k in CRITERIA) / total_w
    return _clamp01(raw)


def path_cost(
    links: Iterable[Mapping[str, object]],
    cfg: Optional[CostConfig] = None,
) -> float:
    """Return cost of a path as the sum of its link costs.

    Each element of `links` is a dict with optional keys `shaped` (bool),
    `rtt_ms`, `loss_pct`, `bandwidth_mbps`, `capacity_mbps`, `risk` (or precomputed `cost`).
    """
    total = 0.0
    for link in links:
        if "cost" in link and link["cost"] is not None:
            total += float(link["cost"])
        else:
            total += link_cost(
                rtt_ms=link.get("rtt_ms"),
                loss_pct=link.get("loss_pct"),
                bandwidth_mbps=link.get("bandwidth_mbps"),
                capacity_mbps=link.get("capacity_mbps"),
                risk=link.get("risk"),
                cfg=cfg,
                shaped=bool(link.get("shaped", True)),
            )
    return round(total, 6)


def path_cost_from_messages(
    path_state_payload: Optional[dict],
    risk_payload: Optional[dict],
    capacity_mbps: Optional[float],
    cfg: Optional[CostConfig] = None,
) -> float:
    """Compute path cost from L2 PATH_STATE and L1 RISK payloads.

    Attributes all measured criteria to the shaped h1-switch link and 0.0 to
    the unshaped switch-h2 link.
    """
    ps = path_state_payload or {}
    rk = risk_payload or {}
    shaped_link = {
        "shaped": True,
        "rtt_ms": ps.get("rtt"),
        "loss_pct": ps.get("loss"),
        "bandwidth_mbps": ps.get("bandwidth"),
        "capacity_mbps": capacity_mbps,
        "risk": rk.get("risk"),
    }
    unshaped_link = {"shaped": False}
    return path_cost([shaped_link, unshaped_link], cfg=cfg)


def validate_and_extract_params(
    message: dict,
    current_version: int,
    weight_range: Tuple[float, float] = (0.0, 1.0),
    now_ms: Optional[int] = None,
) -> Tuple[bool, Optional[int], Optional[Dict[str, float]], Optional[int], Optional[str]]:
    """Validate a PARAMS_UPDATE message from R1.

    Returns (accepted, new_version, new_weights, expiry_ms, reject_reason).
    """
    if message.get("msg_type") != "PARAMS_UPDATE":
        return False, None, None, None, "wrong msg_type"
    ttl = message.get("ttl_ms")
    ts = int(message["timestamp"])
    if now_ms is not None and ttl is not None and (int(now_ms) - ts) > int(ttl):
        return False, None, None, None, "stale PARAMS_UPDATE (ttl_ms exceeded)"

    payload = message.get("payload", {})
    pv = payload.get("params_version")
    if isinstance(pv, bool) or not isinstance(pv, int) or pv < 1:
        return False, None, None, None, "invalid params_version=%r" % (pv,)
    if pv < current_version:
        return False, None, None, None, "stale params_version=%d < %d" % (pv, current_version)

    weights = payload.get("weights")
    new_weights = None
    if weights is not None:
        if not isinstance(weights, dict) or not weights:
            return False, None, None, None, "weights must be a non-empty dict"
        lo, hi = weight_range
        parsed: Dict[str, float] = {}
        for k, v in weights.items():
            if not _is_finite(v) or float(v) < lo or float(v) > hi:
                return False, None, None, None, "weight %s=%r out of range [%s, %s]" % (k, v, lo, hi)
            parsed[str(k)] = float(v)
        if abs(sum(parsed.values()) - 1.0) > 1e-3:
            return False, None, None, None, "weights must sum to 1.0"
        new_weights = parsed

    expiry_ms = ts + int(ttl) if ttl is not None else None
    return True, pv, new_weights, expiry_ms, None
