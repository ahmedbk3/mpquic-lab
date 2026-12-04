"""L6 agent: installs L5-approved OpenFlow rules on OVS switches (report 4.6).

Run (from the repository root):
    python3 -m agents.l6.l6_agent --no-bus          # offline FakeBackend demo
    python3 -m agents.l6.l6_agent                   # on the ZeroMQ bus with OVS
"""
import argparse
import json
import logging
import signal
import sys
import threading
import time
from typing import Dict, List, Optional

from agents.l6 import config
from agents.l6.backend import FakeBackend, OvsBackend, SwitchBackend, execute_plan
from agents.l6.messages import MessageBuilder, ValidationError
from agents.l6.planner import (
    L6State,
    apply_admissible_paths,
    commit_plan,
    mark_unchanged_verdict,
    plan_verdict,
)

log = logging.getLogger("L6")

SUBSCRIBED_TOPICS = ["VERDICT", "ADMISSIBLE_PATHS"]


class L6Agent:
    """Event-driven OpenFlow executor without ZeroMQ code (easy to unit-test)."""

    def __init__(
        self,
        backend: Optional[SwitchBackend] = None,
        settings: Optional[config.Settings] = None,
        topology: Optional[Dict[int, config.PathTopology]] = None,
    ):
        self.settings = settings or config.Settings()
        self.topology = topology or config.DEFAULT_TOPOLOGY
        self.backend = backend or FakeBackend()
        self.builder = MessageBuilder(self.settings)
        self.state = L6State()

    def handle_message(self, message: dict, now_ms: Optional[int] = None) -> List[dict]:
        """Process ADMISSIBLE_PATHS or VERDICT; return [EXEC_REPORT] if applied."""
        kind = message.get("msg_type")
        if kind == "ADMISSIBLE_PATHS":
            self.state = apply_admissible_paths(self.state, message)
            return []
        if kind != "VERDICT":
            return []

        now = int(time.time() * 1000) if now_ms is None else int(now_ms)
        decision, plan, reason = plan_verdict(
            message, self.state, self.settings, now_ms=now, topology=self.topology
        )

        if decision in ("skip_kept", "skip_stale", "skip_duplicate", "skip_no_admissible", "skip_invalid"):
            log.info("skipping VERDICT: %s", reason)
            if decision in ("skip_kept", "skip_stale") and self.settings.emit_report_on_kept_or_stale:
                return self._make_report(message.get("msg_id"), False, list(self.state.installed_rule_ids), now)
            return []

        if decision == "no_change" or plan is None:
            log.debug("%s", reason)
            self.state = mark_unchanged_verdict(self.state, message)
            return []

        ok, err = execute_plan(self.backend, plan)
        if ok:
            self.state = commit_plan(self.state, plan, message)
            log.info("installed rules=%s (verdict=%s)", list(plan.installed_rule_ids), message.get("msg_id"))
            return self._make_report(message.get("msg_id"), True, list(plan.installed_rule_ids), now)

        log.error("installation failed (%s); kept rules=%s", err, list(self.state.installed_rule_ids))
        self.state = mark_unchanged_verdict(self.state, message)
        return self._make_report(message.get("msg_id"), False, list(self.state.installed_rule_ids), now)

    def _make_report(
        self,
        in_reply_to: Optional[str],
        success: bool,
        installed_rules: List[str],
        now_ms: int,
    ) -> List[dict]:
        try:
            return [self.builder.exec_report(in_reply_to, success, installed_rules, now_ms)]
        except ValidationError as error:
            log.error("EXEC_REPORT rejected by schema.json: %s", error.message)
            return []


def run_demo(settings: config.Settings) -> List[dict]:
    """Offline demo (--no-bus) showing install, removal, recovery, and rollback."""
    backend = FakeBackend()
    agent = L6Agent(backend=backend, settings=settings)
    t0 = 1_763_472_031_000
    produced: List[dict] = []

    def feed(msg: dict, now: int) -> None:
        for out in agent.handle_message(msg, now_ms=now):
            produced.append(out)
            print(json.dumps(out, separators=(",", ":")), flush=True)

    def adm(pid: int, ts: int, decision: str = "normal") -> dict:
        links = ["h1-sA", "sA-h2"] if pid == 0 else ["h1-sB", "sB-h2"]
        return {
            "schema_version": "1.0", "msg_type": "ADMISSIBLE_PATHS", "msg_id": "L4-000001",
            "sender": "L4", "timestamp": ts, "ttl_ms": 9000, "in_reply_to": None,
            "payload": {"path_id": pid, "rtt": None, "loss": None, "bandwidth": None,
                        "risk": None, "confidence": None, "severity": None,
                        "decision": decision, "links": links, "cost": 0.2},
        }

    def verdict(vid: str, status: str, s0: int, s1: int, ts: int) -> dict:
        return {
            "schema_version": "1.0", "msg_type": "VERDICT", "msg_id": vid,
            "sender": "L5", "timestamp": ts, "ttl_ms": 100, "in_reply_to": "L3-000001",
            "payload": {"path_id": None, "rtt": None, "loss": None, "bandwidth": None,
                        "risk": None, "confidence": None, "severity": None, "decision": None,
                        "status": status, "split": {"0": s0, "1": s1}, "violated_rules": []},
        }

    # 1. Both paths admissible -> install on sA and sB (success=true)
    feed(adm(0, t0, "prefer"), t0)
    feed(adm(1, t0, "normal"), t0)
    feed(verdict("L5-000001", "approved", 60, 40, t0 + 10), t0 + 20)

    # 2. Path 1 removed -> remove sB rules, keep sA intact (success=true)
    feed(verdict("L5-000002", "corrected", 100, 0, t0 + 100), t0 + 110)

    # 3. Simulate failure on sB during restore -> rollback + EXEC_REPORT success=false
    backend.unreachable_switches.add("sB")
    feed(verdict("L5-000003", "approved", 60, 40, t0 + 200), t0 + 210)
    backend.unreachable_switches.clear()

    # 4. sB reachable again -> install succeeds
    feed(verdict("L5-000004", "approved", 60, 40, t0 + 300), t0 + 310)
    return produced


def run_forever(
    agent: L6Agent,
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
    while not stop["now"]:
        if stop_event is not None and stop_event.is_set():
            break
        if duration_s and time.monotonic() - started >= duration_s:
            break
        message = bus.receive(sub, 50)
        if message is None:
            continue
        now_ms = int(time.time() * 1000)
        for out in agent.handle_message(message, now_ms=now_ms):
            bus.publish(pub, out)

    time.sleep(0.2)
    pub.close()
    sub.close()


def main():
    parser = argparse.ArgumentParser(description="L6 agent: OpenFlow execution")
    parser.add_argument("--backend", choices=["ovs", "fake"], default="ovs",
                        help="switch backend (default: ovs)")
    parser.add_argument("--block-removed", action="store_true",
                        help="install drop rules on removed paths instead of deleting only")
    parser.add_argument("--duration", type=float, default=0, help="stop after N seconds (0 = never)")
    parser.add_argument("--no-bus", action="store_true", help="run offline FakeBackend demo")
    parser.add_argument("--pub", default=None)
    parser.add_argument("--sub", default=None)
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(name)s %(levelname)s %(message)s",
        stream=sys.stderr,
    )

    settings = config.Settings(block_removed_paths=args.block_removed)
    backend: SwitchBackend = (
        FakeBackend() if (args.backend == "fake" or args.no_bus)
        else OvsBackend(timeout_s=settings.ovs_timeout_s)
    )
    log.info("backend=%s block_removed_paths=%s priority=%d",
             type(backend).__name__, settings.block_removed_paths, settings.rule_priority)
    run_forever(L6Agent(backend=backend, settings=settings), args.duration,
                not args.no_bus, args.pub, args.sub)


if __name__ == "__main__":
    main()
