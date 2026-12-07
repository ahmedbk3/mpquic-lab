"""Pure OpenFlow rule planning, diffing, and rollback state for L6.

No ZeroMQ, no subprocess, no clock reads: everything is passed as arguments so
unit tests and replays are 100% deterministic.
"""
import logging
from dataclasses import dataclass, field, replace
from typing import Dict, List, Optional, Set, Tuple

from agents.l6.config import DEFAULT_TOPOLOGY, PathTopology, Settings

log = logging.getLogger("L6")


@dataclass(frozen=True)
class FlowRule:
    """One logical OpenFlow 1.3 rule on a switch (independent of cookie version)."""
    switch: str
    path_id: int
    direction: str          # "h1->h2" | "h2->h1"
    priority: int
    in_port_name: str
    out_port_name: Optional[str]   # None when action == "drop"
    nw_src: str
    nw_dst: str
    action: str = "output"         # "output" | "drop"

    def canonical_key(self) -> tuple:
        return (
            self.switch,
            self.path_id,
            self.direction,
            self.priority,
            self.in_port_name,
            self.out_port_name,
            self.nw_src,
            self.nw_dst,
            self.action,
        )


@dataclass(frozen=True)
class SwitchPlan:
    """Make-before-break update plan for one switch."""
    switch: str
    to_add: Tuple[FlowRule, ...]
    new_cookie: Optional[int]
    old_cookies: Tuple[int, ...]
    old_rules_for_rollback: Tuple[FlowRule, ...]


@dataclass(frozen=True)
class InstallPlan:
    """Full multi-switch installation plan for one VERDICT."""
    changed: bool
    config_version: int
    target_rules: Dict[str, Tuple[FlowRule, ...]]
    switch_plans: Tuple[SwitchPlan, ...]
    target_cookies: Dict[str, int]
    installed_rule_ids: Tuple[str, ...]


@dataclass(frozen=True)
class L6State:
    """Immutable internal state of L6."""
    config_version: int = 0
    installed_rules: Dict[str, Tuple[FlowRule, ...]] = field(default_factory=dict)
    installed_cookies: Dict[str, int] = field(default_factory=dict)
    installed_rule_ids: Tuple[str, ...] = ()
    last_verdict: Optional[dict] = None
    last_verdict_id: Optional[str] = None
    previous_rules: Dict[str, Tuple[FlowRule, ...]] = field(default_factory=dict)
    previous_cookies: Dict[str, int] = field(default_factory=dict)
    admissible_paths: Dict[int, dict] = field(default_factory=dict)
    admissible_empty_msg: Optional[dict] = None
    pending_commands: Tuple[str, ...] = ()


def is_fresh(message: Optional[dict], now_ms: int, default_ttl_ms: Optional[int] = None) -> bool:
    """Return True if message exists and its ttl_ms has not expired."""
    if message is None:
        return False
    ttl = message.get("ttl_ms")
    if ttl is None:
        ttl = default_ttl_ms
    if ttl is None:
        return True
    return (int(now_ms) - int(message["timestamp"])) <= int(ttl)


def format_rule_id(switch: str, cookie: int) -> str:
    """Format rule id as '<switch>-0x<cookie>' (e.g. 'sA-0x0001')."""
    return "%s-0x%04x" % (switch, int(cookie))


def apply_admissible_paths(state: L6State, message: dict) -> L6State:
    """Record latest ADMISSIBLE_PATHS from L4."""
    if message.get("msg_type") != "ADMISSIBLE_PATHS":
        return state
    pid = message.get("payload", {}).get("path_id")
    if pid is None:
        return replace(state, admissible_paths={}, admissible_empty_msg=message)
    new_adm = dict(state.admissible_paths)
    new_adm[int(pid)] = message
    return replace(state, admissible_paths=new_adm)


def _fresh_admissible_ids(state: L6State, now_ms: int) -> Optional[Set[int]]:
    """Return set of fresh admissible path_ids, or None if L4 has never reported."""
    if not state.admissible_paths and state.admissible_empty_msg is None:
        return None
    empty_msg = state.admissible_empty_msg
    empty_fresh = is_fresh(empty_msg, now_ms)
    active: Set[int] = set()
    for pid, msg in state.admissible_paths.items():
        if not is_fresh(msg, now_ms):
            continue
        if empty_fresh and empty_msg is not None and msg["timestamp"] < empty_msg["timestamp"]:
            continue
        if msg.get("payload", {}).get("decision") == "remove":
            continue
        active.add(pid)
    return active


def build_target_rules(
    admissible_ids: Set[int],
    split: Dict[int, int],
    settings: Settings,
    topology: Dict[int, PathTopology] = DEFAULT_TOPOLOGY,
) -> Dict[str, Tuple[FlowRule, ...]]:
    """Compute target OpenFlow rules per switch from (admissible_ids, split)."""
    per_switch: Dict[str, List[FlowRule]] = {t.switch: [] for t in topology.values()}
    for pid in sorted(topology):
        topo = topology[pid]
        active = (pid in admissible_ids) and (split.get(pid, 0) > 0)
        if active:
            per_switch[topo.switch].extend([
                FlowRule(
                    switch=topo.switch, path_id=pid, direction="h1->h2",
                    priority=settings.rule_priority,
                    in_port_name=topo.h1_port_name, out_port_name=topo.h2_port_name,
                    nw_src=topo.h1_ip, nw_dst=topo.h2_ip, action="output",
                ),
                FlowRule(
                    switch=topo.switch, path_id=pid, direction="h2->h1",
                    priority=settings.rule_priority,
                    in_port_name=topo.h2_port_name, out_port_name=topo.h1_port_name,
                    nw_src=topo.h2_ip, nw_dst=topo.h1_ip, action="output",
                ),
            ])
        elif settings.block_removed_paths:
            per_switch[topo.switch].extend([
                FlowRule(
                    switch=topo.switch, path_id=pid, direction="h1->h2",
                    priority=settings.rule_priority,
                    in_port_name=topo.h1_port_name, out_port_name=None,
                    nw_src=topo.h1_ip, nw_dst=topo.h2_ip, action="drop",
                ),
                FlowRule(
                    switch=topo.switch, path_id=pid, direction="h2->h1",
                    priority=settings.rule_priority,
                    in_port_name=topo.h2_port_name, out_port_name=None,
                    nw_src=topo.h2_ip, nw_dst=topo.h1_ip, action="drop",
                ),
            ])
    return {sw: tuple(rules) for sw, rules in sorted(per_switch.items())}


def plan_verdict(
    verdict: dict,
    state: L6State,
    settings: Optional[Settings] = None,
    now_ms: Optional[int] = None,
    topology: Dict[int, PathTopology] = DEFAULT_TOPOLOGY,
) -> Tuple[str, Optional[InstallPlan], str]:
    """Evaluate a VERDICT and build a make-before-break diff plan if needed.

    Returns (kind, plan_or_none, reason) where kind is one of:
      "apply", "no_change", "skip_kept", "skip_stale",
      "skip_duplicate", "skip_no_admissible", "skip_invalid"
    """
    s = settings or Settings()
    if verdict.get("msg_type") != "VERDICT":
        return "skip_invalid", None, "wrong msg_type"

    now = int(verdict["timestamp"]) if now_ms is None else int(now_ms)
    verdict_id = verdict.get("msg_id")
    if verdict_id is not None and verdict_id == state.last_verdict_id:
        return "skip_duplicate", None, "duplicate VERDICT %s" % verdict_id

    if not is_fresh(verdict, now, default_ttl_ms=s.default_verdict_ttl_ms):
        return "skip_stale", None, "stale VERDICT %s (ttl_ms exceeded)" % verdict_id

    payload = verdict.get("payload", {})
    status = payload.get("status")
    if status == "kept":
        return "skip_kept", None, "VERDICT %s has status=kept (no installation)" % verdict_id

    raw_split = payload.get("split")
    if not isinstance(raw_split, dict):
        return "skip_invalid", None, "VERDICT %s missing split" % verdict_id
    split = {int(k): int(v) for k, v in raw_split.items()}

    admissible_ids = _fresh_admissible_ids(state, now)
    if admissible_ids is None:
        return "skip_no_admissible", None, "waiting for ADMISSIBLE_PATHS from L4"

    target_rules = build_target_rules(admissible_ids, split, s, topology=topology)
    switches = sorted(target_rules.keys())

    # Compute diff per switch (ignore cookie version when comparing logical rules).
    changed_switches: List[str] = []
    for sw in switches:
        cur_keys = {r.canonical_key() for r in state.installed_rules.get(sw, ())}
        tgt_keys = {r.canonical_key() for r in target_rules[sw]}
        if cur_keys != tgt_keys:
            changed_switches.append(sw)

    if not changed_switches:
        return "no_change", None, "switch configuration unchanged (idempotent)"

    next_version = state.config_version + 1
    new_cookie = next_version
    switch_plans: List[SwitchPlan] = []
    target_cookies: Dict[str, int] = {}

    for sw in switches:
        old_cookie = state.installed_cookies.get(sw)
        if sw in changed_switches:
            to_add = target_rules[sw]
            sw_new_cookie = new_cookie if to_add else None
            if sw_new_cookie is not None:
                target_cookies[sw] = sw_new_cookie
            switch_plans.append(SwitchPlan(
                switch=sw,
                to_add=to_add,
                new_cookie=sw_new_cookie,
                old_cookies=(old_cookie,) if old_cookie is not None else (),
                old_rules_for_rollback=state.installed_rules.get(sw, ()),
            ))
        else:
            if target_rules[sw] and old_cookie is not None:
                target_cookies[sw] = old_cookie

    rule_ids = tuple(
        format_rule_id(sw, cookie)
        for sw, cookie in sorted(target_cookies.items())
    )
    plan = InstallPlan(
        changed=True,
        config_version=next_version,
        target_rules=target_rules,
        switch_plans=tuple(switch_plans),
        target_cookies=target_cookies,
        installed_rule_ids=rule_ids,
    )
    return "apply", plan, "diff on switches=%s" % changed_switches


def commit_plan(state: L6State, plan: InstallPlan, verdict: dict) -> L6State:
    """Update L6State after a successful installation + barrier."""
    return replace(
        state,
        config_version=plan.config_version,
        previous_rules=dict(state.installed_rules),
        previous_cookies=dict(state.installed_cookies),
        installed_rules=dict(plan.target_rules),
        installed_cookies=dict(plan.target_cookies),
        installed_rule_ids=plan.installed_rule_ids,
        last_verdict=verdict,
        last_verdict_id=verdict.get("msg_id"),
        pending_commands=(),
    )


def mark_unchanged_verdict(state: L6State, verdict: dict) -> L6State:
    """Record verdict id when configuration required no switch change."""
    return replace(state, last_verdict=verdict, last_verdict_id=verdict.get("msg_id"))
