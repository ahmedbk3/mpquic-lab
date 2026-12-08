"""Pure graph and k-shortest-paths logic for L4 (no ZeroMQ, no clock reads, no I/O).

Computes admissible paths between h1 and h2 using networkx.shortest_simple_paths
and common/cost.py edge weights. Recomputes only on startup or events.
"""
import heapq
import logging
from dataclasses import dataclass, field, replace
from typing import Dict, FrozenSet, List, Optional, Set, Tuple

try:
    import networkx as nx
except ImportError:  # pragma: no cover - fallback when networkx is not installed locally
    nx = None

from agents.l4.config import (
    DEFAULT_LINKS,
    DEFAULT_PATH_ROUTES,
    DST_HOST,
    PATH_IDS,
    SRC_HOST,
    LinkSpec,
    Settings,
)
from common.cost import CostConfig, link_cost, validate_and_extract_params

log = logging.getLogger("L4")

HAS_NETWORKX = nx is not None


@dataclass(frozen=True)
class AdmissiblePath:
    """One admissible path entry produced by L4."""
    path_id: int
    links: List[str]
    cost: float
    decision: str


@dataclass(frozen=True)
class L4State:
    """Immutable internal state of L4."""
    graph_version: int = 0
    links: Tuple[LinkSpec, ...] = DEFAULT_LINKS
    failed_links: Dict[str, str] = field(default_factory=dict)  # link_name -> cause
    path_states: Dict[int, dict] = field(default_factory=dict)
    risks: Dict[int, dict] = field(default_factory=dict)
    admissible: Tuple[AdmissiblePath, ...] = ()
    excluded: Dict[int, str] = field(default_factory=dict)      # path_id -> cause (not in schema)
    path_routes: Dict[int, Tuple[str, ...]] = field(
        default_factory=lambda: {pid: tuple(r) for pid, r in DEFAULT_PATH_ROUTES.items()}
    )
    edge_weights: Dict[str, float] = field(default_factory=dict)
    params_version: int = 1
    params_expiry_ms: Optional[int] = None
    cost_weights: Optional[Dict[str, float]] = None

    @classmethod
    def from_settings(cls, settings: Optional[Settings] = None) -> "L4State":
        s = settings or Settings()
        return cls(
            params_version=s.initial_params_version,
            cost_weights=dict(s.cost_weights),
        )


@dataclass(frozen=True)
class RecomputeResult:
    """Result of processing a message or startup trigger."""
    recomputed: bool
    topology_changed: bool
    topology_context: Optional[dict]
    next_state: L4State
    notes: List[str] = field(default_factory=list)


def _cost_config(state: L4State, settings: Settings) -> CostConfig:
    weights = state.cost_weights if state.cost_weights is not None else settings.cost_weights
    return CostConfig(
        weights=weights,
        rtt_ref_ms=settings.rtt_ref_ms,
        loss_ref_pct=settings.loss_ref_pct,
        missing_metric_value=settings.missing_metric_value,
    )


def _is_fresh(message: Optional[dict], now_ms: int) -> bool:
    if message is None:
        return False
    ttl = message.get("ttl_ms")
    if ttl is None:
        return True
    return (int(now_ms) - int(message["timestamp"])) <= int(ttl)


def _link_weight(link: LinkSpec, state: L4State, settings: Settings, now_ms: int) -> float:
    if not link.shaped:
        return 0.0
    pid = link.path_id
    ps_msg = state.path_states.get(pid) if pid is not None else None
    rk_msg = state.risks.get(pid) if pid is not None else None
    ps = ps_msg["payload"] if _is_fresh(ps_msg, now_ms) else {}
    rk = rk_msg["payload"] if _is_fresh(rk_msg, now_ms) else {}
    cap = settings.path_capacities_mbps.get(pid) if pid is not None else None
    return link_cost(
        rtt_ms=ps.get("rtt"),
        loss_pct=ps.get("loss"),
        bandwidth_mbps=ps.get("bandwidth"),
        capacity_mbps=cap,
        risk=rk.get("risk"),
        cfg=_cost_config(state, settings),
        shaped=True,
    )


def _fallback_k_shortest_paths(
    links: Tuple[LinkSpec, ...],
    edge_weights: Dict[str, float],
    src: str,
    dst: str,
    k: int,
) -> List[List[str]]:
    """Pure-Python simple-path enumeration sorted by cost (used only if networkx is absent)."""
    adj: Dict[str, List[Tuple[str, float]]] = {}
    for link in links:
        w = edge_weights.get(link.name, 0.0)
        adj.setdefault(link.u, []).append((link.v, w))
        adj.setdefault(link.v, []).append((link.u, w))

    # Dijkstra / priority queue over simple paths (graphs here are tiny).
    results: List[Tuple[float, List[str]]] = []
    pq: List[Tuple[float, List[str]]] = [(0.0, [src])]
    while pq and len(results) < k:
        cost, path = heapq.heappop(pq)
        node = path[-1]
        if node == dst:
            results.append((cost, path))
            continue
        for nxt, w in adj.get(node, ()):
            if nxt not in path:
                heapq.heappush(pq, (cost + w, path + [nxt]))
    return [p for _c, p in results]


def _k_shortest_node_paths(
    links: Tuple[LinkSpec, ...],
    edge_weights: Dict[str, float],
    src: str,
    dst: str,
    k: int,
) -> List[List[str]]:
    if nx is None:
        return _fallback_k_shortest_paths(links, edge_weights, src, dst, k)
    graph = nx.Graph()
    for link in links:
        graph.add_edge(link.u, link.v, name=link.name, weight=edge_weights.get(link.name, 0.0))
    if src not in graph or dst not in graph:
        return []
    paths: List[List[str]] = []
    try:
        for node_path in nx.shortest_simple_paths(graph, src, dst, weight="weight"):
            paths.append(list(node_path))
            if len(paths) >= k:
                break
    except nx.NetworkXNoPath:
        return []
    return paths


def _node_path_to_links(
    node_path: List[str],
    links: Tuple[LinkSpec, ...],
) -> List[LinkSpec]:
    lookup: Dict[FrozenSet[str], LinkSpec] = {
        frozenset((lk.u, lk.v)): lk for lk in links
    }
    return [lookup[frozenset((u, v))] for u, v in zip(node_path[:-1], node_path[1:])]


def _resolve_path_id(
    link_names: Tuple[str, ...],
    link_objs: List[LinkSpec],
    routes: Dict[int, Tuple[str, ...]],
) -> int:
    for pid, route in sorted(routes.items()):
        if route == link_names:
            return pid
    for lk in link_objs:
        if lk.path_id is not None and lk.path_id not in routes:
            return lk.path_id
    return (max(routes.keys()) + 1) if routes else 0


def _path_risk(
    pid: int,
    link_objs: List[LinkSpec],
    state: L4State,
    now_ms: int,
) -> Optional[float]:
    # Check path_id directly first, then any path_id attached to shaped links.
    candidates: List[int] = [pid]
    for lk in link_objs:
        if lk.path_id is not None and lk.path_id not in candidates:
            candidates.append(lk.path_id)
    risks: List[float] = []
    for cid in candidates:
        rk_msg = state.risks.get(cid)
        if _is_fresh(rk_msg, now_ms):
            val = rk_msg["payload"].get("risk")
            if val is not None:
                risks.append(float(val))
    return max(risks) if risks else None


def recompute(
    state: L4State,
    settings: Optional[Settings] = None,
    now_ms: int = 0,
    trigger: str = "manual",
) -> RecomputeResult:
    """Build weighted graph, compute k shortest paths, filter, prefer disjoint."""
    s = settings or Settings()
    notes: List[str] = []

    # 1. Compute edge weights from common/cost.py.
    edge_weights = {
        lk.name: _link_weight(lk, state, s, now_ms)
        for lk in state.links
    }

    # 2. k-shortest paths between h1 and h2.
    node_paths = _k_shortest_node_paths(state.links, edge_weights, SRC_HOST, DST_HOST, s.k_paths)

    routes = dict(state.path_routes)
    excluded: Dict[int, str] = {}
    candidates: List[Tuple[int, List[str], float, Optional[float]]] = []

    # 3. Exclude paths containing a failed link or risk > risk_exclusion_threshold.
    for node_path in node_paths:
        link_objs = _node_path_to_links(node_path, state.links)
        link_names = [lk.name for lk in link_objs]
        pid = _resolve_path_id(tuple(link_names), link_objs, routes)
        routes[pid] = tuple(link_names)

        failed_reasons = [
            state.failed_links[name] for name in link_names if name in state.failed_links
        ]
        if not failed_reasons:
            ps_msg = state.path_states.get(pid)
            if _is_fresh(ps_msg, now_ms) and ps_msg["payload"].get("available") is False:
                failed_reasons.append("path_down")
        if failed_reasons:
            cause = failed_reasons[0]
            excluded[pid] = cause
            msg = "path %d excluded (%s): links=%s" % (pid, cause, link_names)
            log.info(msg)
            notes.append(msg)
            continue

        risk_val = _path_risk(pid, link_objs, state, now_ms)
        if risk_val is not None and risk_val > s.risk_exclusion_threshold:
            cause = "risk_above_threshold (%.2f > %.2f)" % (risk_val, s.risk_exclusion_threshold)
            excluded[pid] = cause
            msg = "path %d excluded (%s)" % (pid, cause)
            log.info(msg)
            notes.append(msg)
            continue

        cost_val = round(sum(edge_weights[name] for name in link_names), 6)
        candidates.append((pid, link_names, cost_val, risk_val))

    candidates.sort(key=lambda item: (item[2], item[0]))

    # 4. Prefer link-disjoint paths; if none are disjoint keep shared ones and log.
    disjoint: List[Tuple[int, List[str], float, Optional[float]]] = []
    used_links: Set[str] = set()
    for item in candidates:
        lset = set(item[1])
        if not (lset & used_links):
            disjoint.append(item)
            used_links |= lset

    if len(candidates) >= 2 and len(disjoint) < 2:
        selected = list(candidates)
        msg = "no disjoint paths available; keeping %d shared paths (loss of independence)" % len(selected)
        log.warning(msg)
        notes.append(msg)
    else:
        selected = disjoint
        selected_pids = {item[0] for item in selected}
        for item in candidates:
            if item[0] not in selected_pids:
                excluded[item[0]] = "shares_link"
                msg = "path %d excluded (shares_link with lower-cost disjoint path)" % item[0]
                log.info(msg)
                notes.append(msg)

    # Build final AdmissiblePath list with decisions ("prefer" for best cost).
    admissible: List[AdmissiblePath] = []
    for idx, (pid, link_names, cost_val, risk_val) in enumerate(selected):
        if risk_val is not None and risk_val >= s.high_risk_threshold:
            decision = "degrade"
        elif idx == 0:
            decision = "prefer"
        else:
            decision = "normal"
        admissible.append(AdmissiblePath(path_id=pid, links=link_names, cost=cost_val, decision=decision))

    if not admissible:
        msg = "no admissible paths remain (trigger=%s)" % trigger
        log.warning(msg)
        notes.append(msg)

    next_state = replace(
        state,
        graph_version=state.graph_version + 1,
        admissible=tuple(admissible),
        excluded=excluded,
        path_routes=routes,
        edge_weights=edge_weights,
    )
    return RecomputeResult(
        recomputed=True,
        topology_changed=False,
        topology_context=None,
        next_state=next_state,
        notes=notes,
    )


def apply_port_status(
    state: L4State,
    link_name: str,
    up: bool,
    settings: Optional[Settings] = None,
    now_ms: int = 0,
) -> RecomputeResult:
    """Extension point for OpenFlow port-status events.

    # TODO (OpenFlow): call this from an OS-Ken OFPPortStatus listener when a
    # switch port goes down or comes back up.
    """
    failed = dict(state.failed_links)
    changed = False
    if not up and link_name not in failed:
        failed[link_name] = "port_down"
        changed = True
    elif up and link_name in failed:
        del failed[link_name]
        changed = True

    if not changed:
        return RecomputeResult(False, False, None, state)

    updated = replace(state, failed_links=failed)
    res = recompute(updated, settings, now_ms, trigger="port_status:%s" % link_name)
    return replace(
        res,
        topology_changed=True,
        topology_context={"link": link_name, "up": up, "graph_version": res.next_state.graph_version},
    )


def expire_params(state: L4State, settings: Settings, now_ms: int) -> RecomputeResult:
    """A PARAMS_UPDATE that is not renewed expires: back to the default weights
    and version, and the costs are computed again (report 5.4)."""
    if state.params_expiry_ms is None or now_ms <= state.params_expiry_ms:
        return RecomputeResult(False, False, None, state)
    log.info("L4 params_version=%d expired: back to default values", state.params_version)
    restored = replace(
        state,
        params_version=settings.initial_params_version,
        params_expiry_ms=None,
        cost_weights=dict(settings.cost_weights),
    )
    return recompute(restored, settings, now_ms, trigger="params_expired")


def process_message(
    state: L4State,
    message: dict,
    settings: Optional[Settings] = None,
    now_ms: int = 0,
) -> RecomputeResult:
    """Process one incoming bus message; recompute ONLY on relevant events."""
    s = settings or Settings()
    kind = message.get("msg_type")
    payload = message.get("payload", {})

    if kind == "PATH_STATE":
        pid = payload.get("path_id")
        if pid is None:
            return RecomputeResult(False, False, None, state)
        pid = int(pid)
        prev_msg = state.path_states.get(pid)
        prev_avail = prev_msg["payload"].get("available") if prev_msg else None
        new_avail = payload.get("available")

        new_ps = dict(state.path_states)
        new_ps[pid] = message
        failed = dict(state.failed_links)
        route = state.path_routes.get(pid, ())
        shaped_name = route[0] if route else None

        should_recompute = False
        if new_avail is False and prev_avail is not False:
            if shaped_name:
                failed[shaped_name] = "path_down"
            should_recompute = True
        elif new_avail is True and prev_avail is False:
            if shaped_name and failed.get(shaped_name) == "path_down":
                del failed[shaped_name]
            should_recompute = True

        updated = replace(state, path_states=new_ps, failed_links=failed)
        if should_recompute:
            return recompute(updated, s, now_ms, trigger="path_state_availability")
        return RecomputeResult(False, False, None, updated)

    if kind == "RISK":
        pid = payload.get("path_id")
        targets = list(PATH_IDS if pid is None else [int(pid)])
        new_risks = dict(state.risks)
        should_recompute = False

        for target in targets:
            prev_msg = state.risks.get(target)
            prev_r = prev_msg["payload"].get("risk") if prev_msg else None
            prev_sev = prev_msg["payload"].get("severity") if prev_msg else None
            new_r = payload.get("risk")
            new_sev = payload.get("severity")

            was_excluded = prev_r is not None and float(prev_r) > s.risk_exclusion_threshold
            now_excluded = new_r is not None and float(new_r) > s.risk_exclusion_threshold
            if was_excluded != now_excluded:
                should_recompute = True
            # Recompute when risk clears from "high" back to normal/low so path recovers.
            if prev_sev == "high" and new_sev != "high":
                should_recompute = True
            new_risks[target] = message

        updated = replace(state, risks=new_risks)
        if should_recompute:
            return recompute(updated, s, now_ms, trigger="risk_transition")
        return RecomputeResult(False, False, None, updated)

    if kind == "EVENT":
        ev = payload.get("event")
        if ev in ("path_down", "path_degraded", "risk_high", "topology_change"):
            failed = dict(state.failed_links)
            pid = payload.get("path_id")
            if ev == "path_down" and pid is not None:
                route = state.path_routes.get(int(pid), ())
                if route:
                    failed[route[0]] = "path_down"
            updated = replace(state, failed_links=failed)
            return recompute(updated, s, now_ms, trigger="event:%s" % ev)
        return RecomputeResult(False, False, None, state)

    if kind == "PARAMS_UPDATE":
        ok, pv, new_weights, expiry_ms, reason = validate_and_extract_params(
            message, state.params_version, s.weight_range, now_ms=now_ms
        )
        if not ok:
            log.warning("L4 rejected PARAMS_UPDATE %s: %s", message.get("msg_id"), reason)
            return RecomputeResult(False, False, None, state)
        updated = replace(
            state,
            params_version=pv,
            params_expiry_ms=expiry_ms,
            cost_weights=new_weights if new_weights is not None else state.cost_weights,
        )
        return recompute(updated, s, now_ms, trigger="params_update")

    return RecomputeResult(False, False, None, state)
