"""Decisions of R1. PURE LOGIC: no ZeroMQ, no clock, no file (easy to test).

R1 keeps a history of the events, correlates them, and answers each call with
either new parameters or "no change". It never chooses the traffic split.

Active "conditions" kept in memory, and the weights they ask for:
    attack           risk_high on a path          -> attack weights
    security         L5 refusals, security rule   -> attack weights
    degraded         path_degraded (congestion)   -> quality weights
    capacity         L5 refusals, capacity rule   -> bandwidth weight
    none                                          -> default weights
The first one present in this order wins.
"""
import logging
from collections import deque
from dataclasses import dataclass
from typing import Optional

from agents.l4.config import DEFAULT_PATH_ROUTES
from agents.r1 import config

log = logging.getLogger("R1")


@dataclass
class Decision:
    """Answer to one call. values=None means "acknowledged, no change"."""
    values: Optional[dict]
    version: int
    path_id: Optional[int]
    in_reply_to: Optional[str]      # msg_id of the EVENT behind the decision
    reason: str


def check_limits(values, limits=None):
    """Return None if the values are inside the allowed ranges, else the reason (5.4)."""
    lim = limits or config.LIMITS
    weights = values["weights"]
    low, high = lim["weight"]
    for name, w in weights.items():
        if not low <= w <= high:
            return "weight %s=%s outside [%s, %s]" % (name, w, low, high)
        if abs(w - config.WEIGHTS["default"][name]) > lim["weight_change"] + 1e-9:
            return "weight %s=%s changes by more than %s" % (name, w, lim["weight_change"])
    if abs(sum(weights.values()) - 1.0) > 1e-3:
        return "weights do not sum to 1"
    haut, bas = values["seuils"]["haut"], values["seuils"]["bas"]
    for key, value in (("haut", haut), ("bas", bas), ("lambda", values["lambda"])):
        low, high = lim[key]
        if not low <= value <= high:
            return "%s=%s outside [%s, %s]" % (key, value, low, high)
    if not bas < haut:
        return "low threshold %s is not below high threshold %s" % (bas, haut)
    return None


def make_values(weights_name="default", lam=config.DEFAULT_LAMBDA):
    return {"weights": dict(config.WEIGHTS[weights_name]),
            "seuils": dict(config.DEFAULT_SEUILS),
            "lambda": lam}


class R1Policy:
    def __init__(self, settings=None, routes=None):
        self.settings = settings or config.Settings()
        self.routes = routes or DEFAULT_PATH_ROUTES    # path_id -> list of links
        self.history = deque(maxlen=500)               # (time, event name, path_id)
        self.conditions = {}                           # (kind, path_id) -> details
        self.false_alarm_ms = None                     # time of the last false alarm
        self.version = 1                               # the agents start with version 1
        self.sent = make_values()                      # last values sent (None = unknown)

    def sync_version(self, relay_version):
        """R1 was restarted: continue from the version the relay has seen."""
        if relay_version and relay_version > self.version:
            self.version, self.sent = relay_version, None

    # ------------------------------------------------------------------
    def decide(self, events, now_ms, kind="events"):
        """Process the events of one call and return a Decision.

        kind: "events"  normal call (only events still valid are used)
              "step"    "distant systematic" variant: one call per decision step
              "summary" recovery after degraded mode: rebuild the state
        """
        self._forget(now_ms)
        if kind == "summary":
            self.conditions.clear()
        else:
            fresh = [e for e in events
                     if now_ms - e["timestamp"] <= self.settings.event_validity_ms]
            if len(fresh) < len(events):
                log.warning("%d stale event(s) ignored", len(events) - len(fresh))
            events = fresh

        cause = None            # the event that justifies sending parameters
        restore = False         # True after the end of an attack
        false_alarm = False
        for message in sorted(events, key=lambda m: m["timestamp"]):
            payload = message.get("payload") or {}
            name, path_id = payload.get("event"), payload.get("path_id")
            context = payload.get("context") or {}
            self.history.append((message["timestamp"], name, path_id))
            when = now_ms if kind == "summary" else message["timestamp"]
            changed = False

            if name == "risk_high" and path_id is not None:
                changed = self._attack(path_id, when, context)
            elif name == "risk_cleared" and path_id is not None:
                ended = self.conditions.pop(("attack", path_id), None)
                if ended is not None:
                    short = when - ended["since"] < self.settings.false_alarm_ms
                    if short and not ended["confirmed"]:
                        log.info("path %s: short alarm, counted as a false alarm", path_id)
                        self.false_alarm_ms, false_alarm = when, True
                    changed = restore = True
            elif name == "path_degraded" and path_id is not None:
                changed = self._degraded(path_id, when, context)
            elif name == "agent_disagreement":
                violated = context.get("violated_rules") or []
                for rule in ("security", "capacity"):
                    if rule in violated:
                        self.conditions[(rule, None)] = {"since": when, "last": when}
                        changed = True
                if not changed:
                    log.info("disagreement on %s: these rules are never recalibrated", violated)
            elif name == "path_down":
                self._check_shared_links(path_id)
            elif name == "no_path":
                log.error("ALERT: no path available (%s)", context)
            elif name == "topology_change":
                changed = bool(self.conditions)      # send the recalibration again
            elif name == "agent_silent":
                log.error("FAILURE: agent %s is silent since %s ms",
                          context.get("agent"), context.get("silent_ms"))
            else:
                log.warning("unknown event %r ignored", name)

            if changed:
                cause = message

        keep_alive = kind in ("step", "summary") and bool(self.conditions)
        if cause is None and not keep_alive:
            return Decision(None, self.version, None, None, "no change needed")

        values, reason = self._values(now_ms)
        if restore and not self.conditions and false_alarm:
            values["lambda"] = config.LAMBDA_FAST      # forget faster after a false alarm
        problem = check_limits(values)
        if problem:
            log.error("update rejected before sending: %s", problem)
            return Decision(None, self.version, None, None, "rejected: " + problem)
        if values != self.sent:
            self.version += 1                          # new values: new version
            self.sent = values
        path_id = cause["payload"].get("path_id") if cause else None
        return Decision(values, self.version, path_id,
                        cause.get("msg_id") if cause else None, reason)

    # ------------------------------------------------------------------
    def _attack(self, path_id, when, context):
        known = self.conditions.get(("attack", path_id))
        if known is None:
            recent = (self.false_alarm_ms is not None
                      and when - self.false_alarm_ms < self.settings.false_alarm_memory_ms)
            # correlation: a degradation already measured on this path confirms the attack
            self.conditions[("attack", path_id)] = {
                "since": when, "last": when, "renewed": False,
                "confirmed": ("degraded", path_id) in self.conditions,
                "after_false_alarm": recent}
        else:
            known["last"] = when
            known["renewed"] = known["renewed"] or bool(context.get("renewal"))
        return True

    def _degraded(self, path_id, when, context):
        """Congestion or attack? (table 5.4)"""
        attack = self.conditions.get(("attack", path_id))
        if attack is not None:
            log.info("path %s: degradation confirms the attack", path_id)
            attack["confirmed"], attack["last"] = True, when
            return True
        risk = (context.get("risk") or {}).get("risk")
        if risk is not None and risk > config.DEFAULT_SEUILS["haut"]:
            return self._attack(path_id, when, context)
        log.info("path %s degraded without attack: congestion", path_id)
        self.conditions[("degraded", path_id)] = {"since": when, "last": when}
        return True

    def _check_shared_links(self, path_id):
        links = set(self.routes.get(path_id, []))
        shared = [other for other, route in self.routes.items()
                  if other != path_id and links & set(route)]
        if shared:
            log.warning("path %s is down; paths %s share links with it", path_id, shared)
        else:
            log.info("path %s is down; no other path shares its links", path_id)

    def _values(self, now_ms):
        """Parameters wanted for the conditions currently active."""
        kinds = {kind for kind, _ in self.conditions}
        attacks = [c for (kind, _), c in self.conditions.items() if kind == "attack"]
        if attacks:
            # slower forgetting; but just after a false alarm, wait until it persists
            slow = any(not a["after_false_alarm"]
                       or (a["renewed"] and now_ms - a["since"] >= self.settings.false_alarm_ms)
                       for a in attacks)
            return make_values("attack", config.LAMBDA_SLOW if slow
                               else config.DEFAULT_LAMBDA), "attack"
        if "security" in kinds:
            return make_values("attack"), "refusals of the security rule"
        if "degraded" in kinds:
            return make_values("degraded"), "degradation without attack"
        if "capacity" in kinds:
            return make_values("capacity"), "refusals of the capacity rule"
        return make_values(), "back to the default values"

    def _forget(self, now_ms):
        """A condition that is not renewed is forgotten: the agents went back to
        their default values anyway."""
        for key, details in list(self.conditions.items()):
            if now_ms - details["last"] > self.settings.forget_after_ms:
                del self.conditions[key]
