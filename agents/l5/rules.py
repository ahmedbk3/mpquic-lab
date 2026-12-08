"""Deterministic verification and guardrail rules for L5.

This module is PURE LOGIC: no ZeroMQ, no clock reads, no file/network I/O.
Everything it needs is passed as arguments so tests and replays are 100%
deterministic.
"""
import logging
import math
from dataclasses import dataclass, field, replace
from typing import Dict, List, Optional, Tuple

from agents.l5.config import PATH_IDS, Settings

log = logging.getLogger("L5")

RULE_ORDER = ("capacity", "availability", "security", "stability")


@dataclass(frozen=True)
class L5State:
    """Immutable snapshot of L5 internal state."""
    last_split: Dict[int, int]
    consecutive_refusals: int = 0
    disagreement_emitted: bool = False
    step: int = 0
    last_change_step: Optional[int] = None
    last_change_ms: Optional[int] = None
    path_states: Dict[int, dict] = field(default_factory=dict)
    risks: Dict[int, dict] = field(default_factory=dict)
    last_exec_report: Optional[dict] = None
    params_version: int = 1
    params_expiry_ms: Optional[int] = None
    active_high_risk_threshold: Optional[float] = None

    @classmethod
    def from_settings(
        cls,
        settings: Optional[Settings] = None,
        path_ids: Optional[List[int]] = None,
    ) -> "L5State":
        s = settings or Settings()
        pids = list(path_ids or PATH_IDS)
        if set(s.initial_split.keys()) == set(pids):
            split = {pid: int(s.initial_split[pid]) for pid in pids}
        else:
            base = 100 // len(pids)
            split = {pid: base for pid in pids}
            split[pids[0]] += 100 - sum(split.values())
        return cls(last_split=split, params_version=s.initial_params_version)


@dataclass(frozen=True)
class VerdictResult:
    """Output of verifying one PROPOSAL against current L5State."""
    status: str                  # "approved" | "corrected" | "kept"
    split: Dict[int, int]
    violated_rules: List[str]
    emit_disagreement: bool
    next_state: L5State
    notes: List[str] = field(default_factory=list)


def is_fresh(message: Optional[dict], now_ms: int) -> bool:
    """Return True if message exists and its ttl_ms has not expired."""
    if message is None:
        return False
    ttl = message.get("ttl_ms")
    if ttl is None:
        return True
    return (now_ms - int(message["timestamp"])) <= int(ttl)


def _is_number(val) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(val)


def apply_path_state(state: L5State, message: dict) -> L5State:
    """Return updated state with the latest PATH_STATE for its path_id."""
    if message.get("msg_type") != "PATH_STATE":
        return state
    pid = message.get("payload", {}).get("path_id")
    if pid is None:
        return state
    new_ps = dict(state.path_states)
    new_ps[int(pid)] = message
    return replace(state, path_states=new_ps)


def apply_risk(state: L5State, message: dict, path_ids: Optional[List[int]] = None) -> L5State:
    """Return updated state with the latest RISK (path_id None applies to all paths)."""
    if message.get("msg_type") != "RISK":
        return state
    pid = message.get("payload", {}).get("path_id")
    pids = list(path_ids or sorted(state.last_split.keys()))
    targets = pids if pid is None else [int(pid)]
    new_risks = dict(state.risks)
    for target in targets:
        new_risks[target] = message
    return replace(state, risks=new_risks)


def apply_exec_report(state: L5State, message: dict) -> L5State:
    """Return updated state recording the latest EXEC_REPORT from L6."""
    if message.get("msg_type") != "EXEC_REPORT":
        return state
    payload = message.get("payload", {})
    if payload.get("success") is False:
        log.warning("L6 EXEC_REPORT failed (in_reply_to=%s)", message.get("in_reply_to"))
    return replace(state, last_exec_report=message)


def apply_params_update(
    state: L5State,
    message: dict,
    settings: Optional[Settings] = None,
    now_ms: Optional[int] = None,
) -> Tuple[L5State, bool, Optional[str]]:
    """Validate and apply a PARAMS_UPDATE from R1.

    Returns (new_state, accepted, reject_reason). Out-of-range updates are
    rejected and logged without altering state.
    """
    if message.get("msg_type") != "PARAMS_UPDATE":
        return state, False, "wrong msg_type"

    s = settings or Settings()
    if now_ms is not None and not is_fresh(message, now_ms):
        reason = "stale PARAMS_UPDATE (ttl_ms exceeded)"
        log.warning("rejected PARAMS_UPDATE %s: %s", message.get("msg_id"), reason)
        return state, False, reason

    payload = message.get("payload", {})
    pv = payload.get("params_version")
    if isinstance(pv, bool) or not isinstance(pv, int) or pv < s.params_version_min:
        reason = "invalid params_version=%r" % (pv,)
        log.warning("rejected PARAMS_UPDATE %s: %s", message.get("msg_id"), reason)
        return state, False, reason
    if pv < state.params_version:
        reason = "stale params_version=%d < current %d" % (pv, state.params_version)
        log.warning("rejected PARAMS_UPDATE %s: %s", message.get("msg_id"), reason)
        return state, False, reason

    weights = payload.get("weights")
    if weights is not None:
        if not isinstance(weights, dict) or not weights:
            reason = "weights must be a non-empty object"
            log.warning("rejected PARAMS_UPDATE %s: %s", message.get("msg_id"), reason)
            return state, False, reason
        lo, hi = s.weight_range
        for name, w in weights.items():
            if not _is_number(w) or w < lo or w > hi:
                reason = "weight %s=%r outside [%s, %s]" % (name, w, lo, hi)
                log.warning("rejected PARAMS_UPDATE %s: %s", message.get("msg_id"), reason)
                return state, False, reason
        if abs(sum(weights.values()) - 1.0) > 1e-3:
            reason = "weights sum to %.4f instead of 1.0" % sum(weights.values())
            log.warning("rejected PARAMS_UPDATE %s: %s", message.get("msg_id"), reason)
            return state, False, reason

    seuils = payload.get("seuils")
    new_high_threshold = state.active_high_risk_threshold
    if seuils is not None:
        if not isinstance(seuils, dict):
            reason = "seuils must be an object"
            log.warning("rejected PARAMS_UPDATE %s: %s", message.get("msg_id"), reason)
            return state, False, reason
        lo, hi = s.threshold_range
        haut = seuils.get("haut")
        bas = seuils.get("bas")
        for key, val in seuils.items():
            if not _is_number(val) or val < lo or val > hi:
                reason = "seuils.%s=%r outside [%s, %s]" % (key, val, lo, hi)
                log.warning("rejected PARAMS_UPDATE %s: %s", message.get("msg_id"), reason)
                return state, False, reason
        if haut is not None and haut <= 0.0:
            reason = "seuils.haut=%r must be > 0" % (haut,)
            log.warning("rejected PARAMS_UPDATE %s: %s", message.get("msg_id"), reason)
            return state, False, reason
        if haut is not None and bas is not None and bas >= haut:
            reason = "seuils.bas=%s must be below seuils.haut=%s" % (bas, haut)
            log.warning("rejected PARAMS_UPDATE %s: %s", message.get("msg_id"), reason)
            return state, False, reason
        if haut is not None:
            new_high_threshold = float(haut)

    lam = payload.get("lambda")
    if lam is not None:
        lo, hi = s.lambda_range
        if not _is_number(lam) or lam < lo or lam > hi:
            reason = "lambda=%r outside [%s, %s]" % (lam, lo, hi)
            log.warning("rejected PARAMS_UPDATE %s: %s", message.get("msg_id"), reason)
            return state, False, reason

    ttl = message.get("ttl_ms")
    expiry_ms = int(message["timestamp"]) + int(ttl) if ttl is not None else None
    return replace(
        state,
        params_version=pv,
        params_expiry_ms=expiry_ms,
        active_high_risk_threshold=new_high_threshold,
    ), True, None


def _parse_split(raw_split, path_ids: List[int]) -> Optional[Dict[int, float]]:
    """Parse payload.split into {path_id: float}, or return None if malformed."""
    if not isinstance(raw_split, dict):
        return None
    parsed: Dict[int, float] = {}
    for k, v in raw_split.items():
        try:
            pid = int(k)
        except (TypeError, ValueError):
            return None
        if not _is_number(v) or v < 0.0 or v > 100.0:
            return None
        parsed[pid] = float(v)
    if set(parsed.keys()) != set(path_ids):
        return None
    if abs(sum(parsed.values()) - 100.0) > 1e-6:
        return None
    return parsed


def _finalize_verdict(
    state: L5State,
    settings: Settings,
    next_step: int,
    now: int,
    status: str,
    verdict_split: Dict[int, int],
    violated_rules: List[str],
    notes: List[str],
) -> VerdictResult:
    if status == "approved":
        refusals = 0
        disagreement_emitted = False
        emit_disagreement = False
    else:
        refusals = state.consecutive_refusals + 1
        if refusals >= settings.disagreement_threshold and not state.disagreement_emitted:
            emit_disagreement = True
            disagreement_emitted = True
        else:
            emit_disagreement = False
            disagreement_emitted = state.disagreement_emitted

    if status == "kept":
        final_split = dict(state.last_split)
        last_change_step = state.last_change_step
        last_change_ms = state.last_change_ms
    else:
        final_split = dict(verdict_split)
        if final_split != state.last_split:
            last_change_step = next_step
            last_change_ms = now
        else:
            last_change_step = state.last_change_step
            last_change_ms = state.last_change_ms

    next_state = replace(
        state,
        last_split=final_split,
        consecutive_refusals=refusals,
        disagreement_emitted=disagreement_emitted,
        step=next_step,
        last_change_step=last_change_step,
        last_change_ms=last_change_ms,
    )
    return VerdictResult(
        status=status,
        split=final_split,
        violated_rules=violated_rules,
        emit_disagreement=emit_disagreement,
        next_state=next_state,
        notes=notes,
    )


def _solve_two_paths(
    path_ids: List[int],
    bounds: Dict[int, Tuple[int, int]],
    proposed: Dict[int, float],
) -> Optional[Dict[int, int]]:
    """Intersect per-path intervals for 2 paths (x = share of path_ids[0]) and clamp."""
    p0, p1 = path_ids[0], path_ids[1]
    l0, u0 = bounds[p0]
    l1, u1 = bounds[p1]
    if l0 > u0 or l1 > u1:
        return None
    # share_1 = 100 - x in [l1, u1]  <=>  x in [100 - u1, 100 - l1]
    x_min = max(l0, 100 - u1)
    x_max = min(u0, 100 - l1)
    if x_min > x_max:
        return None
    x = int(max(x_min, min(x_max, round(proposed[p0]))))
    return {p0: x, p1: 100 - x}


def _solve_n_paths(
    path_ids: List[int],
    bounds: Dict[int, Tuple[int, int]],
    proposed: Dict[int, float],
) -> Optional[Dict[int, int]]:
    """Closest integer split summing to 100 within [L_i, U_i] for N >= 2 paths."""
    if len(path_ids) == 2:
        return _solve_two_paths(path_ids, bounds, proposed)
    for pid in path_ids:
        if bounds[pid][0] > bounds[pid][1]:
            return None
    if sum(bounds[p][0] for p in path_ids) > 100 or sum(bounds[p][1] for p in path_ids) < 100:
        return None
    # Start by clamping each path, then greedily adjust to sum to 100.
    split = {
        pid: int(max(bounds[pid][0], min(bounds[pid][1], round(proposed[pid]))))
        for pid in path_ids
    }
    diff = 100 - sum(split.values())
    while diff != 0:
        if diff > 0:
            candidates = [p for p in path_ids if split[p] < bounds[p][1]]
            pid = min(candidates, key=lambda p: split[p] - proposed[p])
            split[pid] += 1
            diff -= 1
        else:
            candidates = [p for p in path_ids if split[p] > bounds[p][0]]
            pid = max(candidates, key=lambda p: split[p] - proposed[p])
            split[pid] -= 1
            diff += 1
    return split


def verify(
    proposal: dict,
    state: L5State,
    settings: Optional[Settings] = None,
    now_ms: Optional[int] = None,
) -> VerdictResult:
    """Verify one PROPOSAL deterministically against state and settings."""
    s = settings or Settings()
    now = int(proposal["timestamp"]) if now_ms is None else int(now_ms)
    next_step = state.step + 1
    payload = proposal.get("payload", {})
    path_ids = sorted(state.last_split.keys())
    notes: List[str] = []

    # 1. Check PROPOSAL TTL and params_version staleness / expiry.
    stale_reasons: List[str] = []
    if not is_fresh(proposal, now):
        stale_reasons.append("stale_proposal")
    prop_pv = payload.get("params_version")
    expired_version = None
    if state.params_expiry_ms is not None and now > state.params_expiry_ms:
        # R1 stopped renewing: back to the default values and version (report 5.4).
        # A proposal computed with the expired version is still refused (report 4.5.3).
        log.info("L5 params_version=%d expired: back to default values", state.params_version)
        expired_version = state.params_version
        state = replace(
            state,
            params_version=s.initial_params_version,
            params_expiry_ms=None,
            active_high_risk_threshold=None,
        )
    if prop_pv != state.params_version:
        stale_reasons.append(
            "expired_params_version" if prop_pv == expired_version else "stale_params_version"
        )

    if stale_reasons:
        return _finalize_verdict(
            state, s, next_step, now, "kept", state.last_split, stale_reasons, notes
        )

    proposed = _parse_split(payload.get("split"), path_ids)
    if proposed is None:
        return _finalize_verdict(
            state, s, next_step, now, "kept", state.last_split, ["invalid_split"], notes
        )

    # Determine effective demand and high-risk threshold.
    if s.demand_mbps is not None:
        demand = s.demand_mbps
    else:
        fresh_bws = [
            state.path_states[pid]["payload"].get("bandwidth")
            for pid in path_ids
            if is_fresh(state.path_states.get(pid), now)
        ]
        valid_bws = [float(b) for b in fresh_bws if _is_number(b)]
        demand = sum(valid_bws) if valid_bws and sum(valid_bws) > 0 else None

    high_risk_threshold = (
        state.active_high_risk_threshold
        if state.active_high_risk_threshold is not None
        else s.high_risk_threshold
    )
    in_cooldown = (
        state.last_change_step is not None
        and (next_step - state.last_change_step) < s.min_steps_between_changes
    )

    # 2. Evaluate the 4 deterministic rules per path.
    rule_bounds: Dict[str, Dict[int, Tuple[int, int]]] = {r: {} for r in RULE_ORDER}
    combined_bounds: Dict[int, Tuple[int, int]] = {}
    violated_set = set()

    for pid in path_ids:
        ps_msg = state.path_states.get(pid)
        ps_fresh = is_fresh(ps_msg, now)
        if not ps_fresh:
            msg = "path %d: missing or stale PATH_STATE; capacity rule skipped" % pid
            log.info(msg)
            notes.append(msg)
            available = True
        else:
            available = bool(ps_msg["payload"].get("available", True))

        risk_msg = state.risks.get(pid)
        risk_fresh = is_fresh(risk_msg, now)
        if not risk_fresh:
            msg = "path %d: missing or stale RISK; security cap skipped" % pid
            log.debug(msg)
            notes.append(msg)
            high_risk = False
        else:
            r_val = risk_msg["payload"].get("risk")
            sev = risk_msg["payload"].get("severity")
            high_risk = (r_val >= high_risk_threshold) if _is_number(r_val) else (sev == "high")

        # availability: 0% on an unavailable path
        avail_iv = (0, 0) if not available else (0, 100)

        # capacity: share <= 100 * capacity / demand (when PATH_STATE is fresh)
        cap_mbps = s.path_capacities_mbps.get(pid)
        if ps_fresh and demand is not None and demand > 0 and cap_mbps is not None:
            max_cap = max(0, min(100, int(math.floor(100.0 * cap_mbps / demand + 1e-9))))
            cap_iv = (0, max_cap)
        else:
            cap_iv = (0, 100)

        # security: cap high-risk path, never cut to 0 unless unavailable
        if high_risk:
            min_r = 0 if not available else min(s.min_high_risk_share, s.max_high_risk_share)
            sec_iv = (min_r, s.max_high_risk_share)
        else:
            sec_iv = (0, 100)

        # stability: max change per decision and minimum steps between changes
        last_s = state.last_split[pid]
        if in_cooldown:
            stab_iv = (last_s, last_s)
        else:
            stab_iv = (max(0, last_s - s.max_change_points),
                       min(100, last_s + s.max_change_points))

        per_rule = {
            "capacity": cap_iv,
            "availability": avail_iv,
            "security": sec_iv,
            "stability": stab_iv,
        }
        val = proposed[pid]
        for rule_name, (lo, hi) in per_rule.items():
            rule_bounds[rule_name][pid] = (lo, hi)
            if val < lo - 1e-9 or val > hi + 1e-9:
                violated_set.add(rule_name)

        # TODO: define rule priority order when rules conflict (the design report
        # leaves rule priority TBD). Currently strict intersection is enforced,
        # returning status "kept" when the intersection is empty.
        combined_bounds[pid] = (
            max(iv[0] for iv in per_rule.values()),
            min(iv[1] for iv in per_rule.values()),
        )

    violated_rules = [r for r in RULE_ORDER if r in violated_set]

    # 3-5. Solve intersection -> approved / corrected / kept.
    solved = _solve_n_paths(path_ids, combined_bounds, proposed)
    if solved is None:
        return _finalize_verdict(
            state, s, next_step, now, "kept", state.last_split, violated_rules, notes
        )

    if not violated_rules:
        return _finalize_verdict(
            state, s, next_step, now, "approved", solved, [], notes
        )

    return _finalize_verdict(
        state, s, next_step, now, "corrected", solved, violated_rules, notes
    )
