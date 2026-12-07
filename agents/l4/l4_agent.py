"""L4 agent: computes and publishes admissible paths on startup and events.

Run (from the repository root):
    python3 -m agents.l4.l4_agent --no-bus          # offline demo, prints JSON
    python3 -m agents.l4.l4_agent                   # on the ZeroMQ bus
"""
import argparse
import json
import logging
import signal
import sys
import threading
import time
from typing import List, Optional

from agents.l4 import config
from agents.l4.graph import (
    L4State,
    apply_port_status,
    expire_params,
    process_message,
    recompute,
)
from agents.l4.messages import MessageBuilder, ValidationError

log = logging.getLogger("L4")

SUBSCRIBED_TOPICS = ["RISK", "PATH_STATE", "EVENT", "PARAMS_UPDATE"]


class L4Agent:
    """Event-driven admissible-path computation (no ZeroMQ code)."""

    def __init__(self, settings: Optional[config.Settings] = None):
        self.settings = settings or config.Settings()
        self.builder = MessageBuilder(self.settings)
        self.state = L4State.from_settings(self.settings)
        self.last_publish_ms: Optional[int] = None

    def _build_admissible_messages(self, now_ms: int) -> List[dict]:
        messages: List[dict] = []
        try:
            if not self.state.admissible:
                messages.append(self.builder.admissible_empty(now_ms))
            else:
                for p in self.state.admissible:
                    messages.append(
                        self.builder.admissible_path(p.path_id, p.links, p.cost, p.decision, now_ms)
                    )
        except ValidationError as error:
            log.error("ADMISSIBLE_PATHS rejected by schema.json: %s", error.message)
        if messages:
            self.last_publish_ms = now_ms
        return messages

    def startup(self, now_ms: Optional[int] = None) -> List[dict]:
        """Run initial graph computation and return ADMISSIBLE_PATHS messages."""
        now = int(time.time() * 1000) if now_ms is None else int(now_ms)
        res = recompute(self.state, self.settings, now, trigger="startup")
        self.state = res.next_state
        return self._build_admissible_messages(now)

    def handle_port_status(self, link_name: str, up: bool, now_ms: Optional[int] = None) -> List[dict]:
        """Handle an OpenFlow port-status update (extension point)."""
        now = int(time.time() * 1000) if now_ms is None else int(now_ms)
        res = apply_port_status(self.state, link_name, up, self.settings, now)
        self.state = res.next_state
        if not res.recomputed:
            return []
        out = self._build_admissible_messages(now)
        if res.topology_changed:
            try:
                out.append(
                    self.builder.topology_change_event(
                        self.settings.severity_topology_change,
                        res.topology_context or {},
                        now,
                    )
                )
            except ValidationError as error:
                log.error("EVENT topology_change rejected by schema.json: %s", error.message)
        return out

    def handle_message(self, message: dict, now_ms: Optional[int] = None) -> List[dict]:
        """Process one incoming bus message; return messages to publish if recomputed."""
        now = int(time.time() * 1000) if now_ms is None else int(now_ms)
        res = process_message(self.state, message, self.settings, now)
        self.state = res.next_state
        if not res.recomputed:
            return []
        return self._build_admissible_messages(now)

    def check_params_expiry(self, now_ms: Optional[int] = None) -> List[dict]:
        """Go back to the default weights if R1 stopped renewing its parameters."""
        now = int(time.time() * 1000) if now_ms is None else int(now_ms)
        res = expire_params(self.state, self.settings, now)
        self.state = res.next_state
        if not res.recomputed:
            return []
        return self._build_admissible_messages(now)

    def maybe_republish(self, now_ms: Optional[int] = None) -> List[dict]:
        """Re-publish current ADMISSIBLE_PATHS at low fixed period (no recompute)."""
        now = int(time.time() * 1000) if now_ms is None else int(now_ms)
        period_ms = int(round(self.settings.republish_period_s * 1000))
        if period_ms <= 0:
            return []
        if self.last_publish_ms is not None and (now - self.last_publish_ms) < period_ms:
            return []
        return self._build_admissible_messages(now)


def run_demo(settings: config.Settings) -> List[dict]:
    """Offline demonstration (--no-bus) showing startup, risk_high, and path_down."""
    agent = L4Agent(settings)
    t0 = 1_763_472_031_000
    produced: List[dict] = []

    def emit(msgs: List[dict]) -> None:
        for m in msgs:
            produced.append(m)
            print(json.dumps(m, separators=(",", ":")), flush=True)

    emit(agent.startup(t0))
    emit(agent.handle_message({
        "schema_version": "1.0", "msg_type": "RISK", "msg_id": "L1-000001",
        "sender": "L1", "timestamp": t0 + 100, "ttl_ms": 1500, "in_reply_to": None,
        "payload": {"path_id": 1, "rtt": None, "loss": None, "bandwidth": None,
                    "risk": 0.90, "confidence": 0.9, "severity": "high", "decision": "remove"},
    }, t0 + 100))
    emit(agent.handle_port_status("h1-sB", up=False, now_ms=t0 + 200))
    return produced


def run_forever(
    agent: L4Agent,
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

    started = time.monotonic()
    for m in agent.startup(int(time.time() * 1000)):
        bus.publish(pub, m)

    while not stop["now"]:
        if stop_event is not None and stop_event.is_set():
            break
        if duration_s and time.monotonic() - started >= duration_s:
            break
        message = bus.receive(sub, 100)
        now_ms = int(time.time() * 1000)
        if message is not None:
            for out in agent.handle_message(message, now_ms=now_ms):
                bus.publish(pub, out)
        for out in agent.check_params_expiry(now_ms=now_ms):
            bus.publish(pub, out)
        for out in agent.maybe_republish(now_ms=now_ms):
            bus.publish(pub, out)

    time.sleep(0.2)
    pub.close()
    sub.close()


def main():
    parser = argparse.ArgumentParser(description="L4 agent: admissible paths")
    parser.add_argument(
        "--scenario",
        choices=sorted(config.SCENARIO_CAPACITIES.keys()),
        default="dual-fiber",
        help="topology scenario for link capacities (default: dual-fiber)",
    )
    parser.add_argument("--republish", type=float, default=None,
                        help="re-publish period in seconds (default: 3.0)")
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
    if args.republish is not None:
        settings.republish_period_s = args.republish

    log.info(
        "scenario=%s k=%d exclusion=%.2f republish=%.1fs",
        settings.scenario, settings.k_paths,
        settings.risk_exclusion_threshold, settings.republish_period_s,
    )
    run_forever(L4Agent(settings), args.duration, not args.no_bus, args.pub, args.sub)


if __name__ == "__main__":
    main()
