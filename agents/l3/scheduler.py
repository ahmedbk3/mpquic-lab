"""Pure scheduling logic for L3 (no ZeroMQ, no clock reads, no I/O).

Computes a traffic split proposal via inverse-cost weighting over admissible
and available paths, subject to high-risk floor/cap alignment and three
anti-oscillation guards (step limit, cooldown delay, hysteresis).
"""
import logging
from dataclasses import dataclass, field, replace
from typing import Dict, List, Optional, Tuple

from agents.l3.config import PATH_IDS, Settings
from common.cost import CostConfig, path_cost_from_messages, validate_and_extract_params

log = logging.getLogger("L3")


@dataclass(frozen=True)
class L3State:
    """Immutable snapshot of L3 internal state."""
    last_applied_split: Dict[int, int]
    last_important_change_ms: Optional[int] = None
    actions: Dict[int, str] = field(default_factory=dict)
    preferred_path: Optional[int] = None
    degraded_paths: Dict[int, bool] = field(default_factory=dict)
    path_states: Dict[int, dict] = field(default_factory=dict)
    risks: Dict[int, dict] = field(default_factory=dict)
    admissible_paths: Dict[int, dict] = field(default_factory=dict)
    admissible_empty_msg: Optional[dict] = None
    pending_proposals: Dict[str, dict] = field(default_factory=dict)
    params_version: int = 1
    params_expiry_ms: Optional[int] = None
    cost_weights: Optional[Dict[str, float]] = None
    no_path_emitted: bool = False
    path_change_count: int = 0
    split_change_count: int = 0

    @classmethod
    def from_settings(
        cls,
        settings: Optional[Settings] = None,
        path_ids: Optional[List[int]] = None,
    ) -> "L3State":
        s = settings or Settings()
        pids = list(path_ids or PATH_IDS)
        if set(s.initial_split.keys()) == set(pids):
            split = {pid: int(s.initial_split[pid]) for pid in pids}
        else:
            base = 100 // len(pids)
            split = {pid: base for pid in pids}
            split[pids[0]] += 100 - sum(split.values())
        return cls(
            last_applied_split=split,
            actions={pid: "normal" for pid in pids},
            params_version=s.initial_params_version,
            cost_weights=dict(s.cost_weights),
        )


@dataclass(frozen=True)
class StepResult:
    """Output of one L3 decision step."""
    split: Dict[int, int]
    actions: Dict[int, str]
    params_version: int
    emit_no_path: bool
    no_path_context: Optional[dict]
    costs: Dict[int, float]
    next_state: L3State
    notes: List[str] = field(default_factory=list)


def is_fresh(message: Optional[dict], now_ms: int) -> bool:
    """Return True if message exists and its ttl_ms has not expired."""
    if message is None:
        return False
    ttl = message.get("ttl_ms")
    if ttl is None:
        return True
    return (int(now_ms) - int(message["timestamp"])) <= int(ttl)


def _cost_config(state: L3State, settings: Settings) -> CostConfig:
    weights = state.cost_weights if state.cost_weights is not None else settings.cost_weights
    return CostConfig(
        weights=weights,
        rtt_ref_ms=settings.rtt_ref_ms,
        loss_ref_pct=settings.loss_ref_pct,
        missing_metric_value=settings.missing_metric_value,
    )


def apply_path_state(state: L3State, message: dict) -> L3State:
    if message.get("msg_type") != "PATH_STATE":
        return state
    pid = message.get("payload", {}).get("path_id")
    if pid is None:
        return state
    new_ps = dict(state.path_states)
    new_ps[int(pid)] = message
    return replace(state, path_states=new_ps)


def apply_risk(state: L3State, message: dict, path_ids: Optional[List[int]] = None) -> L3State:
    if message.get("msg_type") != "RISK":
        return state
    pid = message.get("payload", {}).get("path_id")
    pids = list(path_ids or sorted(state.last_applied_split.keys()))
    targets = pids if pid is None else [int(pid)]
    new_risks = dict(state.risks)
    for target in targets:
        new_risks[target] = message
    return replace(state, risks=new_risks)


def apply_admissible_paths(state: L3State, message: dict) -> L3State:
    if message.get("msg_type") != "ADMISSIBLE_PATHS":
        return state
    payload = message.get("payload", {})
    pid = payload.get("path_id")
    if pid is None:
        # Explicit empty admissible set from L4 invalidates older path entries.
        return replace(state, admissible_paths={}, admissible_empty_msg=message)
    new_adm = dict(state.admissible_paths)
    new_adm[int(pid)] = message
    return replace(state, admissible_paths=new_adm)


def apply_params_update(
    state: L3State,
    message: dict,
    settings: Optional[Settings] = None,
    now_ms: Optional[int] = None,
) -> Tuple[L3State, bool, Optional[str]]:
    s = settings or Settings()
    ok, pv, new_weights, expiry_ms, reason = validate_and_extract_params(
        message, state.params_version, s.weight_range, now_ms=now_ms
    )
    if not ok:
        log.warning("L3 rejected PARAMS_UPDATE %s: %s", message.get("msg_id"), reason)
        return state, False, reason
    return replace(
        state,
        params_version=pv,
        params_expiry_ms=expiry_ms,
        cost_weights=new_weights if new_weights is not None else state.cost_weights,
    ), True, None


def expire_params(state: L3State, settings: Settings, now_ms: int) -> L3State:
    """A PARAMS_UPDATE that is not renewed expires: back to the default values
    and the default version (report 4.3.6)."""
    if state.params_expiry_ms is None or now_ms <= state.params_expiry_ms:
        return state
    log.info("L3 params_version=%d expired: back to default values", state.params_version)
    return replace(
        state,
        params_version=settings.initial_params_version,
        params_expiry_ms=None,
        cost_weights=dict(settings.cost_weights),
    )


def record_proposal(state: L3State, proposal_msg: dict, max_pending: int = 50) -> L3State:
    """Remember a published PROPOSAL msg_id so its VERDICT can be matched."""
    pending = dict(state.pending_proposals)
    pending[proposal_msg["msg_id"]] = proposal_msg
    if len(pending) > max_pending:
        oldest = list(pending.keys())[:-max_pending]
        for k in oldest:
            del pending[k]
    return replace(state, pending_proposals=pending)


def apply_verdict(
    state: L3State,
    verdict_msg: dict,
    settings: Optional[Settings] = None,
    now_ms: Optional[int] = None,
) -> Tuple[L3State, Optional[Dict[int, int]]]:
    """Match VERDICT.in_reply_to with a pending PROPOSAL and update applied split.

    Returns (new_state, split_to_apply) or (state, None) if unmatched/invalid.
    """
    if verdict_msg.get("msg_type") != "VERDICT":
        return state, None
    s = settings or Settings()
    in_reply_to = verdict_msg.get("in_reply_to")
    if not in_reply_to or in_reply_to not in state.pending_proposals:
        log.debug("ignoring VERDICT with unknown in_reply_to=%r", in_reply_to)
        return state, None

    raw_split = verdict_msg.get("payload", {}).get("split")
    if not isinstance(raw_split, dict):
        return state, None
    new_split = {int(k): int(v) for k, v in raw_split.items()}
    if set(new_split.keys()) != set(state.last_applied_split.keys()) or sum(new_split.values()) != 100:
        return state, None

    prev = state.last_applied_split
    pending = dict(state.pending_proposals)
    del pending[in_reply_to]

    split_changes = state.split_change_count + (1 if new_split != prev else 0)
    prev_primary = max(prev.keys(), key=lambda p: (prev[p], -p))
    new_primary = max(new_split.keys(), key=lambda p: (new_split[p], -p))
    path_changes = state.path_change_count + (1 if new_primary != prev_primary else 0)

    max_delta = max(abs(new_split[p] - prev[p]) for p in new_split)
    now = int(verdict_msg["timestamp"]) if now_ms is None else int(now_ms)
    last_imp_ms = (
        now if max_delta >= s.important_change_points else state.last_important_change_ms
    )

    next_state = replace(
        state,
        last_applied_split=new_split,
        last_important_change_ms=last_imp_ms,
        pending_proposals=pending,
        split_change_count=split_changes,
        path_change_count=path_changes,
    )
    return next_state, new_split


def _round_shares_to_100(raw: Dict[int, float], path_ids: List[int]) -> Dict[int, int]:
    """Largest-remainder integer rounding preserving sum == 100."""
    floors = {pid: int(raw[pid]) for pid in path_ids}
    rem = 100 - sum(floors.values())
    order = sorted(path_ids, key=lambda p: (-(raw[p] - floors[p]), p))
    for pid in order[:rem]:
        floors[pid] += 1
    return floors


def _compute_target_shares(
    eligible: List[int],
    all_pids: List[int],
    costs: Dict[int, float],
    high_risk_flags: Dict[int, bool],
    settings: Settings,
) -> Dict[int, int]:
    """Inverse-cost weighting with high-risk floor/cap consistent with L5."""
    weights = {pid: 1.0 / (costs[pid] + max(1e-6, settings.cost_epsilon)) for pid in eligible}
    total_w = sum(weights.values())
    raw = {pid: 100.0 * weights[pid] / total_w for pid in eligible}

    risky = [pid for pid in eligible if high_risk_flags.get(pid, False)]
    safe = [pid for pid in eligible if pid not in risky]

    if risky and safe:
        # Cap high-risk paths at high_risk_cap_share and keep at least floor_share.
        fixed: Dict[int, float] = {}
        for pid in risky:
            clamped = max(float(settings.high_risk_floor_share),
                          min(float(settings.high_risk_cap_share), raw[pid]))
            fixed[pid] = clamped
        remaining = max(0.0, 100.0 - sum(fixed.values()))
        safe_w = sum(weights[pid] for pid in safe)
        for pid in safe:
            fixed[pid] = remaining * weights[pid] / safe_w
        raw = fixed
    elif risky and not safe:
        # All eligible paths are high-risk: preserve non-zero floor where possible.
        floor = min(settings.high_risk_floor_share, 100 // len(eligible))
        rem = 100.0 - floor * len(eligible)
        raw = {pid: floor + rem * weights[pid] / total_w for pid in eligible}

    full_raw = {pid: raw.get(pid, 0.0) for pid in all_pids}
    return _round_shares_to_100(full_raw, all_pids)


def _apply_step_limit(
    last_split: Dict[int, int],
    target_split: Dict[int, int],
    eligible: List[int],
    all_pids: List[int],
    max_change: int,
) -> Dict[int, int]:
    """Bound per-decision split change to max_change points while summing to 100."""
    if len(all_pids) == 2:
        p0, p1 = all_pids[0], all_pids[1]
        delta = target_split[p0] - last_split[p0]
        if abs(delta) > max_change:
            step = max_change if delta > 0 else -max_change
            x = max(0, min(100, last_split[p0] + step))
            return {p0: x, p1: 100 - x}
        return dict(target_split)

    # Generic N-path step limiter.
    deltas = {p: target_split[p] - last_split[p] for p in all_pids}
    max_abs = max(abs(d) for d in deltas.values())
    if max_abs <= max_change:
        return dict(target_split)
    scale = float(max_change) / float(max_abs)
    raw = {p: max(0.0, last_split[p] + deltas[p] * scale) for p in all_pids}
    total = sum(raw.values())
    if total > 0:
        raw = {p: 100.0 * raw[p] / total for p in all_pids}
    return _round_shares_to_100(raw, all_pids)


def step(
    state: L3State,
    settings: Optional[Settings] = None,
    now_ms: int = 0,
) -> StepResult:
    """Compute one L3 decision step deterministically (pure function)."""
    s = settings or Settings()
    path_ids = sorted(state.last_applied_split.keys())
    notes: List[str] = []

    # 1. Freshness check on ADMISSIBLE_PATHS, PATH_STATE, and RISK.
    empty_msg = state.admissible_empty_msg
    empty_fresh = is_fresh(empty_msg, now_ms)
    if empty_msg is not None and not empty_fresh:
        msg = "ADMISSIBLE_PATHS empty marker expired; treating as absent"
        log.info(msg)
        notes.append(msg)

    admissible_ids = set()
    for pid, adm_msg in state.admissible_paths.items():
        if is_fresh(adm_msg, now_ms):
            if not (empty_fresh and empty_msg is not None and adm_msg["timestamp"] < empty_msg["timestamp"]):
                admissible_ids.add(pid)
        else:
            msg = "path %d: ADMISSIBLE_PATHS expired; treating as absent" % pid
            log.info(msg)
            notes.append(msg)

    if not admissible_ids and not state.admissible_paths and empty_msg is None:
        msg = "ADMISSIBLE_PATHS missing; no admissible paths known"
        log.info(msg)
        notes.append(msg)

    available_map: Dict[int, bool] = {}
    risk_map: Dict[int, Optional[float]] = {}
    high_risk_flags: Dict[int, bool] = {}

    for pid in path_ids:
        ps_msg = state.path_states.get(pid)
        if not is_fresh(ps_msg, now_ms):
            msg = "path %d: missing or stale PATH_STATE; treating as absent/unavailable" % pid
            log.info(msg)
            notes.append(msg)
            available_map[pid] = False
        else:
            available_map[pid] = bool(ps_msg["payload"].get("available", True))

        rk_msg = state.risks.get(pid)
        if not is_fresh(rk_msg, now_ms):
            msg = "path %d: missing or stale RISK; treating risk as absent" % pid
            log.debug(msg)
            notes.append(msg)
            risk_map[pid] = None
            high_risk_flags[pid] = False
        else:
            r_val = rk_msg["payload"].get("risk")
            sev = rk_msg["payload"].get("severity")
            risk_map[pid] = float(r_val) if r_val is not None else None
            high_risk_flags[pid] = (
                (float(r_val) >= s.high_risk_threshold) if r_val is not None else (sev == "high")
            )

    eligible = [pid for pid in path_ids if pid in admissible_ids and available_map[pid]]

    # Edge case: no available/admissible paths -> emit no_path once, keep last split.
    if not eligible:
        actions = {pid: "remove" for pid in path_ids}
        emit_no_path = not state.no_path_emitted
        context = {
            "admissible": sorted(admissible_ids),
            "available": {str(pid): available_map[pid] for pid in path_ids},
            "kept_split": {str(k): v for k, v in sorted(state.last_applied_split.items())},
        }
        next_state = replace(
            state,
            actions=actions,
            no_path_emitted=True,
        )
        return StepResult(
            split=dict(state.last_applied_split),
            actions=actions,
            params_version=state.params_version,
            emit_no_path=emit_no_path,
            no_path_context=context if emit_no_path else None,
            costs={},
            next_state=next_state,
            notes=notes,
        )

    # 2. Compute path costs with common/cost.py.
    cfg = _cost_config(state, s)
    costs: Dict[int, float] = {}
    for pid in eligible:
        ps_payload = state.path_states[pid]["payload"]
        rk_payload = state.risks[pid]["payload"] if is_fresh(state.risks.get(pid), now_ms) else None
        cap = s.path_capacities_mbps.get(pid)
        costs[pid] = path_cost_from_messages(ps_payload, rk_payload, cap, cfg=cfg)

    # 3. Compute proposed split.
    if len(eligible) == 1:
        only = eligible[0]
        proposed_split = {pid: (100 if pid == only else 0) for pid in path_ids}
    else:
        target_split = _compute_target_shares(eligible, path_ids, costs, high_risk_flags, s)
        max_delta = max(abs(target_split[p] - state.last_applied_split[p]) for p in path_ids)
        in_cooldown = (
            state.last_important_change_ms is not None
            and (now_ms - state.last_important_change_ms) < s.min_change_interval_ms
        )
        if in_cooldown and max_delta >= s.important_change_points:
            proposed_split = dict(state.last_applied_split)
        else:
            proposed_split = _apply_step_limit(
                state.last_applied_split, target_split, eligible, path_ids, s.max_change_points
            )

    # 4. Assign actions with hysteresis (Guard 3).
    best_pid = min(eligible, key=lambda p: (costs[p], p))
    pref = state.preferred_path
    if pref in eligible and pref != best_pid:
        if costs[best_pid] + s.prefer_hysteresis_margin < costs[pref]:
            pref = best_pid
    else:
        pref = best_pid

    new_degraded = dict(state.degraded_paths)
    actions: Dict[int, str] = {}
    for pid in path_ids:
        if pid not in eligible:
            actions[pid] = "remove"
            new_degraded[pid] = False
            continue
        r = risk_map[pid]
        c = costs[pid]
        was_deg = state.degraded_paths.get(pid, False)
        if not was_deg:
            deg = (r is not None and r >= s.enter_degrade_risk) or (c >= s.enter_degrade_cost)
        else:
            risk_ok = (r is None) or (r <= s.leave_degrade_risk)
            cost_ok = c <= s.leave_degrade_cost
            deg = not (risk_ok and cost_ok)
        new_degraded[pid] = deg
        if deg:
            actions[pid] = "degrade"
        elif pid == pref:
            actions[pid] = "prefer"
        else:
            actions[pid] = "normal"

    next_state = replace(
        state,
        actions=actions,
        preferred_path=pref,
        degraded_paths=new_degraded,
        no_path_emitted=False,
    )
    return StepResult(
        split=proposed_split,
        actions=actions,
        params_version=state.params_version,
        emit_no_path=False,
        no_path_context=None,
        costs=costs,
        next_state=next_state,
        notes=notes,
    )
