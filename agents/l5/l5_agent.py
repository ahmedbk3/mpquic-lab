"""L5 agent: deterministic verification and guardrail of L3 split proposals.

Run (from the repository root, see agents/l5/README.md):
    python3 -m agents.l5.l5_agent --no-bus          # offline demo, prints JSON
    python3 -m agents.l5.l5_agent                   # on the ZeroMQ bus
    python3 -m agents.l5.l5_agent --demand 125      # dual-fiber with 125 Mbps demand
"""
import argparse
import json
import logging
import signal
import sys
import threading
import time
from typing import List, Optional

from agents.l5 import config
from agents.l5.messages import MessageBuilder, ValidationError
from agents.l5.rules import (
    L5State,
    apply_exec_report,
    apply_params_update,
    apply_path_state,
    apply_risk,
    verify,
)
from common.renewal import renewal_due

log = logging.getLogger("L5")

SUBSCRIBED_TOPICS = [
    "PROPOSAL",
    "PATH_STATE",
    "RISK",
    "EXEC_REPORT",
    "PARAMS_UPDATE",
]


class L5Agent:
    """Event-driven logic of L5, without ZeroMQ code (easy to unit-test)."""

    def __init__(self, settings: Optional[config.Settings] = None, path_ids: Optional[List[int]] = None):
        self.settings = settings or config.Settings()
        self.path_ids = list(path_ids or config.PATH_IDS)
        self.builder = MessageBuilder(self.settings)
        self.state = L5State.from_settings(self.settings, self.path_ids)
        self.last_disagreement_ms = None

    def handle_path_state(self, message: dict) -> None:
        self.state = apply_path_state(self.state, message)

    def handle_risk(self, message: dict) -> None:
        self.state = apply_risk(self.state, message, self.path_ids)

    def handle_exec_report(self, message: dict) -> None:
        self.state = apply_exec_report(self.state, message)

    def handle_params_update(self, message: dict, now_ms: Optional[int] = None) -> bool:
        now = int(time.time() * 1000) if now_ms is None else int(now_ms)
        new_state, accepted, _reason = apply_params_update(
            self.state, message, self.settings, now_ms=now
        )
        self.state = new_state
        return accepted

    def handle_proposal(self, message: dict, now_ms: Optional[int] = None) -> List[dict]:
        """Verify one PROPOSAL and return [VERDICT] (plus EVENT if triggered)."""
        if message.get("msg_type") != "PROPOSAL":
            return []
        now = int(time.time() * 1000) if now_ms is None else int(now_ms)
        result = verify(message, self.state, self.settings, now_ms=now)
        self.state = result.next_state

        outgoing: List[dict] = []
        in_reply_to = message.get("msg_id")
        try:
            verdict_msg = self.builder.verdict(
                in_reply_to=in_reply_to,
                status=result.status,
                split=result.split,
                violated_rules=result.violated_rules,
                now_ms=now,
            )
            outgoing.append(verdict_msg)

            # renewal (report 5.4): L5 still refuses and R1's parameters are expiring
            renewal = (not result.emit_disagreement and result.status != "approved"
                       and self.state.disagreement_emitted
                       # only for the rules R1 can act on
                       and {"security", "capacity"} & set(result.violated_rules)
                       and renewal_due(self.state.params_expiry_ms,
                                       self.last_disagreement_ms, now))
            if result.emit_disagreement or renewal:
                self.last_disagreement_ms = now
                context = {
                    "consecutive_refusals": self.state.consecutive_refusals,
                    "last_verdict_status": result.status,
                    "violated_rules": result.violated_rules,
                    "proposed_split": message.get("payload", {}).get("split"),
                    "verdict_split": {str(k): v for k, v in sorted(result.split.items())},
                }
                if renewal:
                    context["renewal"] = True
                event_msg = self.builder.event(
                    event_name="agent_disagreement",
                    severity=self.settings.severity_agent_disagreement,
                    context=context,
                    now_ms=now,
                    path_id=None,
                    in_reply_to=in_reply_to,
                )
                outgoing.append(event_msg)
        except ValidationError as error:
            log.error("outgoing message rejected by schema.json: %s", error.message)
        return outgoing

    def handle_message(self, message: dict, now_ms: Optional[int] = None) -> List[dict]:
        """Dispatch any subscribed bus message and return outgoing messages."""
        kind = message.get("msg_type")
        if kind == "PATH_STATE":
            self.handle_path_state(message)
            return []
        if kind == "RISK":
            self.handle_risk(message)
            return []
        if kind == "EXEC_REPORT":
            self.handle_exec_report(message)
            return []
        if kind == "PARAMS_UPDATE":
            self.handle_params_update(message, now_ms=now_ms)
            return []
        if kind == "PROPOSAL":
            return self.handle_proposal(message, now_ms=now_ms)
        return []


def run_demo(settings: config.Settings) -> List[dict]:
    """Offline demonstration (--no-bus) exercising the report example and edge cases."""
    agent = L5Agent(settings)
    t0 = 1_763_472_031_000
    produced: List[dict] = []

    def feed(msg: dict, now_ms: int) -> None:
        out = agent.handle_message(msg, now_ms=now_ms)
        for m in out:
            produced.append(m)
            print(json.dumps(m, separators=(",", ":")), flush=True)

    # 1. Path states (both available), initial traffic moves to 60/40 and clears cooldown.
    feed({
        "schema_version": "1.0", "msg_type": "PATH_STATE", "msg_id": "L2-000001",
        "sender": "L2", "timestamp": t0, "ttl_ms": 1500, "in_reply_to": None,
        "payload": {"path_id": 0, "rtt": 12.4, "loss": 0.3, "bandwidth": 84.2,
                    "risk": None, "confidence": 0.9, "severity": None, "decision": None,
                    "jitter": 1.1, "available": True},
    }, t0)
    feed({
        "schema_version": "1.0", "msg_type": "PATH_STATE", "msg_id": "L2-000002",
        "sender": "L2", "timestamp": t0, "ttl_ms": 1500, "in_reply_to": None,
        "payload": {"path_id": 1, "rtt": 41.3, "loss": 4.0, "bandwidth": 6.2,
                    "risk": None, "confidence": 0.9, "severity": None, "decision": None,
                    "jitter": 3.0, "available": True},
    }, t0)

    def prop(msg_id, ts, split):
        return {
            "schema_version": "1.0", "msg_type": "PROPOSAL", "msg_id": msg_id,
            "sender": "L3", "timestamp": ts, "ttl_ms": 100, "in_reply_to": None,
            "payload": {"path_id": None, "rtt": None, "loss": None, "bandwidth": None,
                        "risk": None, "confidence": None, "severity": None, "decision": None,
                        "split": split, "actions": {"0": "prefer", "1": "degrade"},
                        "params_version": 1},
        }

    feed(prop("L3-000001", t0 + 100, {"0": 60, "1": 40}), t0 + 105)
    feed(prop("L3-000002", t0 + 200, {"0": 60, "1": 40}), t0 + 205)

    # 2. High risk arrives on path 1 (annex B values), then L3 proposes 90/10 -> 80/20.
    feed({
        "schema_version": "1.0", "msg_type": "RISK", "msg_id": "L1-000001",
        "sender": "L1", "timestamp": t0 + 250, "ttl_ms": 1500, "in_reply_to": None,
        "payload": {"path_id": 1, "rtt": None, "loss": None, "bandwidth": None,
                    "risk": 0.62, "confidence": 0.81, "severity": "high", "decision": "degrade"},
    }, t0 + 250)

    feed(prop("L3-000003", t0 + 300, {"0": 90, "1": 10}), t0 + 305)  # report example -> corrected 80/20
    feed(prop("L3-000004", t0 + 400, {"0": 90, "1": 10}), t0 + 405)  # refusal #2
    feed(prop("L3-000005", t0 + 500, {"0": 90, "1": 10}), t0 + 700)  # stale proposal -> refusal #3 + EVENT
    return produced


def run_forever(
    agent: L5Agent,
    duration_s: float = 0,
    use_bus: bool = True,
    pub_endpoint: Optional[str] = None,
    sub_endpoint: Optional[str] = None,
    stop_event: Optional[threading.Event] = None,
) -> None:
    """Listen for messages on the bus and publish VERDICT / EVENT until stopped."""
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
    time.sleep(0.5)  # let ZeroMQ subscriptions reach the proxy

    started = time.monotonic()
    while not stop["now"]:
        if stop_event is not None and stop_event.is_set():
            break
        if duration_s and time.monotonic() - started >= duration_s:
            break
        message = bus.receive(sub, 50)
        if message is None:
            continue
        now_ms = int(time.time() * 1000)
        for outgoing in agent.handle_message(message, now_ms=now_ms):
            bus.publish(pub, outgoing)
            log.info(
                "published %s %s (in_reply_to=%s): %s",
                outgoing["msg_type"],
                outgoing["msg_id"],
                outgoing.get("in_reply_to"),
                json.dumps(outgoing["payload"], separators=(",", ":")),
            )

    time.sleep(0.2)
    pub.close()
    sub.close()


def main():
    parser = argparse.ArgumentParser(description="L5 agent: verification and guardrails")
    parser.add_argument(
        "--scenario",
        choices=sorted(config.SCENARIO_CAPACITIES.keys()),
        default="dual-fiber",
        help="topology scenario for link capacities (default: dual-fiber)",
    )
    parser.add_argument(
        "--demand",
        type=float,
        default=None,
        help="offered traffic demand in Mbps (default: 100.0 on bus, 125.0 in --no-bus demo)",
    )
    parser.add_argument("--duration", type=float, default=0, help="stop after N seconds (0 = never)")
    parser.add_argument(
        "--no-bus",
        action="store_true",
        help="run the offline demo and print VERDICT/EVENT JSON without ZeroMQ",
    )
    parser.add_argument("--pub", default=None, help="bus endpoint to publish to")
    parser.add_argument("--sub", default=None, help="bus endpoint to subscribe on")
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
    if args.demand is not None:
        settings.demand_mbps = args.demand
    elif args.no_bus:
        settings.demand_mbps = 125.0  # matches the 80% capacity example in the report

    log.info(
        "scenario=%s capacities=%s demand=%s Mbps verdict_ttl_ms=%d",
        settings.scenario,
        settings.path_capacities_mbps,
        settings.demand_mbps,
        settings.verdict_ttl_ms,
    )

    agent = L5Agent(settings)
    run_forever(agent, args.duration, not args.no_bus, args.pub, args.sub)


if __name__ == "__main__":
    main()
