"""L2 agent: measures the state of each path and publishes it (report 4.2).

Run (from the repository root, see agents/l2/README.md):
    python3 -m agents.l2.l2_agent --source sim --no-bus     # demo, no network, no ZeroMQ
    python3 -m agents.l2.l2_agent --source lab              # in the Mininet lab, on the bus

L2 decides nothing and learns nothing: it only smooths measurements and reports.
"""
import argparse
import json
import logging
import signal
import sys
import threading
import time

from agents.l2 import config
from agents.l2.messages import MessageBuilder, ValidationError
from agents.l2.path_stats import PathStats
from agents.l2.sources import LabSource, PicoquicSource, SimulatedSource
from common.renewal import renewal_due

log = logging.getLogger("L2")


class L2Agent:
    """The logic of the agent, without any network code (so it is easy to test)."""

    def __init__(self, source, settings=None, path_ids=None):
        self.settings = settings or config.Settings()
        self.path_ids = list(path_ids or config.PATH_IDS)
        self.source = source
        self.builder = MessageBuilder(self.settings)
        self.stats = {pid: PathStats(pid, self.settings) for pid in self.path_ids}
        self.last_risk = {}         # path_id -> last RISK message received from L1
        self.last_event_ms = {}     # (path_id, event) -> when we last emitted it
        self.params_expiry_ms = None    # end of validity of R1's parameters

    # ---- Messages from the bus ----
    def handle_message(self, message):
        if message.get("msg_type") == "PARAMS_UPDATE":
            # only the validity matters: it tells when path_degraded must be sent again
            ttl = message.get("ttl_ms")
            self.params_expiry_ms = None if ttl is None else message["timestamp"] + ttl
        else:
            self.handle_risk(message)

    # ---- RISK messages from L1 (needed for the "sans risque élevé" condition) ----
    def handle_risk(self, message):
        if message.get("msg_type") != "RISK":
            return
        path_id = message["payload"].get("path_id")
        # path_id null means "all paths"
        targets = self.path_ids if path_id is None else [path_id]
        for pid in targets:
            self.last_risk[pid] = message

    def risk_is_high(self, path_id, now_ms):
        message = self.last_risk.get(path_id)
        if message is None:
            return False
        ttl = message.get("ttl_ms")
        if ttl is not None and now_ms - message["timestamp"] > ttl:
            return False        # too old: treated as "no information" (report 5.1)
        return message["payload"].get("severity") == "high"

    # ---- One measurement period ----
    def tick(self, now_ms):
        """Measure, update the statistics and return the messages to publish."""
        samples = self.source.read_all(self.path_ids, now_ms)
        messages = []
        for pid in self.path_ids:
            stats = self.stats[pid]
            events = stats.update(samples.get(pid), now_ms, self.risk_is_high(pid, now_ms))
            snapshot = stats.snapshot()
            # renewal (report 5.4): the degradation is still there
            renew = (not events and stats.degraded and not self.risk_is_high(pid, now_ms)
                     and renewal_due(self.params_expiry_ms,
                                     self.last_event_ms.get((pid, "path_degraded")), now_ms))
            try:
                messages.append(self.builder.path_state(snapshot, now_ms))
                for name in events:
                    event = self._make_event(name, pid, snapshot, now_ms)
                    if event is not None:
                        messages.append(event)
                if renew:
                    self.last_event_ms[(pid, "path_degraded")] = now_ms
                    event = self.builder.event(
                        "path_degraded", snapshot, self.settings.severity_path_degraded,
                        (self.last_risk.get(pid) or {}).get("payload"), now_ms)
                    event["payload"]["context"]["renewal"] = True
                    messages.append(event)
            except ValidationError as error:
                # Never publish a message that breaks schema.json.
                log.error("message for path %s rejected by the schema: %s", pid, error.message)
        return messages

    def _make_event(self, name, path_id, snapshot, now_ms):
        # Anti-repetition: not twice the same event for the same path in a short time.
        key = (path_id, name)
        last = self.last_event_ms.get(key)
        if last is not None and now_ms - last < self.settings.min_event_gap_s * 1000:
            return None
        self.last_event_ms[key] = now_ms
        if name == "path_down":
            severity = self.settings.severity_path_down
        else:
            severity = self.settings.severity_path_degraded
        risk_message = self.last_risk.get(path_id)
        risk_payload = risk_message["payload"] if risk_message else None
        return self.builder.event(name, snapshot, severity, risk_payload, now_ms)


# ======================================================================
# Main loop (time, ZeroMQ, CPU measurement)
# ======================================================================
def run_forever(agent, duration_s=0, use_bus=True, pub_endpoint=None, sub_endpoint=None,
               stop_event=None):
    """Run one tick per period until Ctrl+C, SIGTERM, `duration_s` seconds (0 = no limit)
    or until `stop_event` (a threading.Event, used by the tests) is set."""
    stop = {"now": False}

    def request_stop(_signum, _frame):
        stop["now"] = True
    if threading.current_thread() is threading.main_thread():   # signals only work there
        signal.signal(signal.SIGINT, request_stop)
        signal.signal(signal.SIGTERM, request_stop)

    pub = sub = None
    if use_bus:
        from common import bus           # imported here: --no-bus works without ZeroMQ
        pub = bus.make_publisher(pub_endpoint or bus.PUBLISH_ENDPOINT)
        sub = bus.make_subscriber(["RISK", "PARAMS_UPDATE"], sub_endpoint or bus.SUBSCRIBE_ENDPOINT)
        time.sleep(0.5)                  # let ZeroMQ connect before the first message

    try:                                 # psutil is optional: only for the cost report (5.6)
        import psutil
        process = psutil.Process()
        process.cpu_percent(None)
    except ImportError:
        process = None

    period = agent.settings.period_s
    started = time.monotonic()
    next_tick = started
    ticks = 0
    work_times = []

    while not stop["now"]:
        if stop_event is not None and stop_event.is_set():
            break
        if duration_s and time.monotonic() - started >= duration_s:
            break
        t0 = time.monotonic()

        if use_bus:                      # read the RISK messages waiting in the queue
            while True:
                message = bus.receive(sub, 0)
                if message is None:
                    break
                agent.handle_message(message)

        for message in agent.tick(int(time.time() * 1000)):
            if use_bus:
                bus.publish(pub, message)
            else:
                print(json.dumps(message, separators=(",", ":")), flush=True)

        work = time.monotonic() - t0     # time spent working in this period
        work_times.append(work)
        ticks += 1
        if ticks % 20 == 0:
            log_cost(process, work_times, period)

        next_tick += period
        delay = next_tick - time.monotonic()
        if delay > 0:
            time.sleep(delay)
        else:
            log.warning("period overrun by %.0f ms: the source is too slow for this period",
                        -delay * 1000)
            next_tick = time.monotonic()

    log_cost(process, work_times, period)
    if use_bus:
        time.sleep(0.2)                  # let the last messages leave
        pub.close()
        sub.close()


def log_cost(process, work_times, period):
    """Cost of L2 (report 5.6 asks for CPU and memory): time per period, CPU, memory."""
    if not work_times:
        return
    text = "%d periods, work per period: mean %.1f ms, max %.1f ms (period = %.0f ms)" % (
        len(work_times), 1000 * sum(work_times) / len(work_times),
        1000 * max(work_times), 1000 * period)
    if process is not None:
        text += ", CPU %.1f %%, memory %.0f MB" % (
            process.cpu_percent(None), process.memory_info().rss / 1e6)
    log.info(text)


def build_source(name, settings):
    if name == "sim":
        return SimulatedSource()
    if name == "lab":
        return LabSource(settings)
    return PicoquicSource()


def main():
    parser = argparse.ArgumentParser(description="L2 agent: state of each path")
    parser.add_argument("--source", choices=["sim", "lab", "picoquic"], default="sim")
    parser.add_argument("--period", type=float, default=None, help="measurement period in seconds")
    parser.add_argument("--duration", type=float, default=0, help="stop after N seconds (0 = never)")
    parser.add_argument("--no-bus", action="store_true",
                        help="print the messages on the screen instead of publishing them")
    parser.add_argument("--pub", default=None, help="bus endpoint to publish to")
    parser.add_argument("--sub", default=None, help="bus endpoint to subscribe on")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()

    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(name)s %(levelname)s %(message)s", stream=sys.stderr)

    settings = config.Settings()
    if args.period:
        settings.period_s = args.period
    log.info("period %.0f ms, message validity (ttl_ms) %d ms",
             settings.period_s * 1000, settings.ttl_ms)

    try:
        source = build_source(args.source, settings)
    except (RuntimeError, NotImplementedError) as error:
        sys.exit("error: %s" % error)       # e.g. the Mininet lab is not running

    agent = L2Agent(source, settings)
    run_forever(agent, args.duration, not args.no_bus, args.pub, args.sub)


if __name__ == "__main__":
    main()
