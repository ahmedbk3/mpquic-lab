"""L3 agent: risk-aware multipath scheduler publishing PROPOSAL every step.

Run (from the repository root):
    python3 -m agents.l3.l3_agent --no-bus          # offline demo, prints JSON
    python3 -m agents.l3.l3_agent                   # on the ZeroMQ bus
"""
import argparse
import json
import logging
import signal
import sys
import threading
import time
from typing import List, Optional

from agents.l3 import config
from agents.l3.applier import Applier, LogApplier
from agents.l3.messages import MessageBuilder, ValidationError
from agents.l3.scheduler import (
    L3State,
    apply_admissible_paths,
    apply_params_update,
    apply_path_state,
    apply_risk,
    apply_verdict,
    expire_params,
    record_proposal,
    step,
)

log = logging.getLogger("L3")

SUBSCRIBED_TOPICS = [
    "PATH_STATE",
    "RISK",
    "ADMISSIBLE_PATHS",
    "VERDICT",
    "PARAMS_UPDATE",
]


class L3Agent:
    """Periodic scheduler logic without ZeroMQ code (easy to unit-test)."""

    def __init__(
        self,
        settings: Optional[config.Settings] = None,
        applier: Optional[Applier] = None,
        path_ids: Optional[List[int]] = None,
    ):
        self.settings = settings or config.Settings()
        self.path_ids = list(path_ids or config.PATH_IDS)
        self.applier = applier or LogApplier()
        self.builder = MessageBuilder(self.settings)
        self.state = L3State.from_settings(self.settings, self.path_ids)

    def handle_message(self, message: dict, now_ms: Optional[int] = None) -> None:
        """Process one incoming bus message (state update or VERDICT from L5)."""
        kind = message.get("msg_type")
        if kind == "PATH_STATE":
            self.state = apply_path_state(self.state, message)
        elif kind == "RISK":
            self.state = apply_risk(self.state, message, self.path_ids)
        elif kind == "ADMISSIBLE_PATHS":
            self.state = apply_admissible_paths(self.state, message)
        elif kind == "PARAMS_UPDATE":
            now = int(time.time() * 1000) if now_ms is None else int(now_ms)
            self.state, _ok, _reason = apply_params_update(
                self.state, message, self.settings, now_ms=now
            )
        elif kind == "VERDICT":
            now = int(time.time() * 1000) if now_ms is None else int(now_ms)
            new_state, applied = apply_verdict(
                self.state, message, self.settings, now_ms=now
            )
            self.state = new_state
            if applied is not None:
                self.applier.apply(applied, message)

    def tick(self, now_ms: Optional[int] = None) -> List[dict]:
        """Run one decision step and return [PROPOSAL] (+ EVENT no_path if triggered)."""
        now = int(time.time() * 1000) if now_ms is None else int(now_ms)
        self.state = expire_params(self.state, self.settings, now)
        res = step(self.state, self.settings, now_ms=now)
        self.state = res.next_state

        outgoing: List[dict] = []
        try:
            prop_msg = self.builder.proposal(
                split=res.split,
                actions=res.actions,
                params_version=res.params_version,
                now_ms=now,
            )
            self.state = record_proposal(self.state, prop_msg)
            outgoing.append(prop_msg)

            if res.emit_no_path:
                outgoing.append(
                    self.builder.no_path_event(
                        self.settings.severity_no_path,
                        res.no_path_context or {},
                        now_ms=now,
                    )
                )
        except ValidationError as error:
            log.error("outgoing L3 message rejected by schema.json: %s", error.message)
        return outgoing


def run_demo(settings: config.Settings) -> List[dict]:
    """Offline demonstration (--no-bus) showing normal -> high risk -> recovery."""
    agent = L3Agent(settings)
    t0 = 1_763_472_031_000
    produced: List[dict] = []

    def feed_inputs(now: int, risk1: float, sev1: str) -> None:
        agent.handle_message({
            "schema_version": "1.0", "msg_type": "ADMISSIBLE_PATHS", "msg_id": "L4-000001",
            "sender": "L4", "timestamp": now, "ttl_ms": 9000, "in_reply_to": None,
            "payload": {"path_id": 0, "rtt": None, "loss": None, "bandwidth": None,
                        "risk": None, "confidence": None, "severity": None,
                        "decision": "prefer", "links": ["h1-sA", "sA-h2"], "cost": 0.24},
        }, now_ms=now)
        agent.handle_message({
            "schema_version": "1.0", "msg_type": "ADMISSIBLE_PATHS", "msg_id": "L4-000002",
            "sender": "L4", "timestamp": now, "ttl_ms": 9000, "in_reply_to": None,
            "payload": {"path_id": 1, "rtt": None, "loss": None, "bandwidth": None,
                        "risk": None, "confidence": None, "severity": None,
                        "decision": "normal", "links": ["h1-sB", "sB-h2"], "cost": 0.41},
        }, now_ms=now)
        agent.handle_message({
            "schema_version": "1.0", "msg_type": "PATH_STATE", "msg_id": "L2-000001",
            "sender": "L2", "timestamp": now, "ttl_ms": 1500, "in_reply_to": None,
            "payload": {"path_id": 0, "rtt": 12.0, "loss": 0.3, "bandwidth": 84.0,
                        "risk": None, "confidence": 0.9, "severity": None, "decision": None,
                        "jitter": 1.0, "available": True},
        }, now_ms=now)
        agent.handle_message({
            "schema_version": "1.0", "msg_type": "PATH_STATE", "msg_id": "L2-000002",
            "sender": "L2", "timestamp": now, "ttl_ms": 1500, "in_reply_to": None,
            "payload": {"path_id": 1, "rtt": 25.0, "loss": 0.5, "bandwidth": 40.0,
                        "risk": None, "confidence": 0.9, "severity": None, "decision": None,
                        "jitter": 2.0, "available": True},
        }, now_ms=now)
        agent.handle_message({
            "schema_version": "1.0", "msg_type": "RISK", "msg_id": "L1-000001",
            "sender": "L1", "timestamp": now, "ttl_ms": 1500, "in_reply_to": None,
            "payload": {"path_id": 1, "rtt": None, "loss": None, "bandwidth": None,
                        "risk": risk1, "confidence": 0.9, "severity": sev1,
                        "decision": "degrade" if sev1 == "high" else "normal"},
        }, now_ms=now)

    # Simulate approved feedback for 3 phases: low -> high -> low risk on path 1
    phases = [(0.05, "low"), (0.62, "high"), (0.62, "high"), (0.62, "high"), (0.05, "low"), (0.05, "low")]
    for idx, (r1, sev1) in enumerate(phases):
        now = t0 + idx * 250
        feed_inputs(now, r1, sev1)
        for m in agent.tick(now):
            produced.append(m)
            print(json.dumps(m, separators=(",", ":")), flush=True)
            if m["msg_type"] == "PROPOSAL":
                agent.handle_message({
                    "schema_version": "1.0", "msg_type": "VERDICT",
                    "msg_id": "L5-%06d" % (idx + 1), "sender": "L5",
                    "timestamp": now + 5, "ttl_ms": 100, "in_reply_to": m["msg_id"],
                    "payload": {"path_id": None, "rtt": None, "loss": None, "bandwidth": None,
                                "risk": None, "confidence": None, "severity": None, "decision": None,
                                "status": "approved", "split": m["payload"]["split"], "violated_rules": []},
                }, now_ms=now + 5)
    return produced


def run_forever(
    agent: L3Agent,
    duration_s: float = 0,
    use_bus: bool = True,
    pub_endpoint: Optional[str] = None,
    sub_endpoint: Optional[str] = None,
    stop_event: Optional[threading.Event] = None,
) -> None:
    if not use_bus:
        run_demo(agent.settings)
        return

    stop = {"now": False}

    def request_stop(_signum, _frame):
        stop["now"] = True

    if threading.current_thread() is threading.main_thread():
        signal.signal(signal.SIGINT, request_stop)
        signal.signal(signal.SIGTERM, request_stop)

    from common import bus
    pub = bus.make_publisher(pub_endpoint or bus.PUBLISH_ENDPOINT)
    sub = bus.make_subscriber(SUBSCRIBED_TOPICS, sub_endpoint or bus.SUBSCRIBE_ENDPOINT)
    time.sleep(0.5)  # let ZeroMQ subscriptions connect

    period = agent.settings.step_s
    started = time.monotonic()
    next_tick = started

    while not stop["now"]:
        if stop_event is not None and stop_event.is_set():
            break
        if duration_s and time.monotonic() - started >= duration_s:
            break

        # Drain all waiting inputs (PATH_STATE, RISK, ADMISSIBLE_PATHS, VERDICT, PARAMS_UPDATE).
        while True:
            message = bus.receive(sub, 0)
            if message is None:
                break
            agent.handle_message(message, now_ms=int(time.time() * 1000))

        for out in agent.tick(int(time.time() * 1000)):
            bus.publish(pub, out)

        next_tick += period
        delay = next_tick - time.monotonic()
        if delay > 0:
            time.sleep(delay)
        else:
            next_tick = time.monotonic()

    time.sleep(0.2)
    pub.close()
    sub.close()


def main():
    parser = argparse.ArgumentParser(description="L3 agent: risk-aware multipath scheduler")
    parser.add_argument(
        "--scenario",
        choices=sorted(config.SCENARIO_CAPACITIES.keys()),
        default="dual-fiber",
        help="topology scenario for link capacities (default: dual-fiber)",
    )
    parser.add_argument("--step", type=float, default=None, help="decision step in seconds (default: 0.1)")
    parser.add_argument("--duration", type=float, default=0, help="stop after N seconds (0 = never)")
    parser.add_argument("--no-bus", action="store_true", help="run offline demo without ZeroMQ")
    parser.add_argument("--pub", default=None)
    parser.add_argument("--sub", default=None)
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(name)s %(levelname)s %(message)s",
        stream=sys.stderr,
    )

    settings = config.Settings(
        scenario=args.scenario,
        path_capacities_mbps=dict(config.SCENARIO_CAPACITIES[args.scenario]),
    )
    if args.step is not None:
        settings.step_s = args.step

    log.info(
        "scenario=%s step=%.0fms ttl=%dms max_change=%d min_delay=%dms path_changes=%d",
        settings.scenario, settings.step_s * 1000, settings.ttl_ms,
        settings.max_change_points, settings.min_change_interval_ms, 0,
    )
    run_forever(L3Agent(settings), args.duration, not args.no_bus, args.pub, args.sub)


if __name__ == "__main__":
    main()
