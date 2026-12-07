"""The R1 relay (report 5.2, 5.3 and 5.5). A local module, NOT a decision agent.

    bus --EVENT--> relay --DEALER/ROUTER tcp--> R1
    bus <--PARAMS_UPDATE-- relay <-------------- R1

What it does:
  * filters the events: version, order, freshness, anti-repetition;
  * groups the events received during a short window into one call;
  * waits for the answer at most T_R1, with a limited number of tries;
  * watches R1 (HEARTBEAT) and switches between NOMINAL, DEGRADED and RECOVERY;
  * reports agents that stop talking (agent_silent);
  * counts the cost, and publishes a copy of each exchange for the journal.

Run (from the repository root):
    python3 -m agents.r1.relay                       # on the bus, "on event" variant
    python3 -m agents.r1.relay --mode systematic     # one call per decision step
    python3 -m agents.r1.relay --no-bus              # offline demo, no network
"""
import argparse
import json
import logging
import signal
import sys
import threading
import time

from agents.r1 import config
from agents.r1.cost import CostSampler
from agents.r1.messages import MessageBuilder, ValidationError

log = logging.getLogger("RELAIS")

NOMINAL, DEGRADED, RECOVERY = "NOMINAL", "DEGRADED", "RECOVERY"

# messages that agents send again and again: their silence means a failure
PERIODIC_TOPICS = ["PATH_STATE", "RISK", "ADMISSIBLE_PATHS", "PROPOSAL", "VERDICT"]
SUBSCRIBED_TOPICS = ["EVENT"] + PERIODIC_TOPICS
# conditions that have no "end" event: considered finished after forget_after_ms
NO_END_EVENT = ("path_degraded", "agent_disagreement")


class Relay:
    """Logic only, no network. Each method returns (to_r1, to_bus):
    the messages to send to R1 and the messages to publish on the bus."""

    def __init__(self, settings=None, mode="event"):
        self.settings = settings or config.RelaySettings()
        self.mode = mode                      # "event" or "systematic"
        self.builder = MessageBuilder("RELAIS")
        self.state = NOMINAL
        self.batch = []                       # events waiting for the next call
        self.batch_since = None
        self.pending = {}                     # request_id -> {request, first, sent, tries}
        self.request_count = 0
        self.params_version = 1               # last version published on the bus
        self.last_seen = {}                   # sender -> (counter, timestamp) of events
        self.last_accepted = {}               # (event, path) -> timestamp
        self.kept = {}                        # (event, path) -> last event, for recovery
        self.heard = {}                       # agent -> (time, ttl, msg_type)
        self.silent = set()                   # agents already reported
        self.context = {}                     # (msg_type, path) -> payload (systematic)
        self.probe = None                     # (msg_id, sent time) of the open probe
        self.probe_misses = 0
        self.next_probe_ms = None
        self.slow_in_a_row = 0
        self.counters = dict.fromkeys(
            ["events", "filtered", "calls", "retries", "updates", "acks", "timeouts",
             "late", "probes", "bytes_to_r1", "bytes_from_r1"], 0)

    # ------------------------------------------------------------------
    # Messages from the bus
    # ------------------------------------------------------------------
    def on_bus(self, message, now_ms):
        out = ([], [])
        kind = message.get("msg_type")
        sender = message.get("sender")
        if kind in PERIODIC_TOPICS:
            if message.get("ttl_ms") is not None:
                self.heard[sender] = (now_ms, message["ttl_ms"], kind)
                self.silent.discard(sender)
            payload = message.get("payload") or {}
            if kind in ("PATH_STATE", "RISK"):
                self.context[(kind, payload.get("path_id"))] = payload
            if kind == "PROPOSAL" and self.mode == "systematic" and self.state == NOMINAL:
                self._call("step", self._take_batch(), now_ms, out)
        elif kind == "EVENT" and sender != "RELAIS":     # our own events: already handled
            self._accept(message, now_ms, out)
        return out

    def _accept(self, message, now_ms, out):
        """Reception checks (5.1) and anti-repetition (5.3)."""
        self.counters["events"] += 1
        payload = message.get("payload") or {}
        name, path_id = payload.get("event"), payload.get("path_id")
        key = (name, path_id)

        reason = None
        try:
            sender, counter = message["sender"], int(message["msg_id"].split("-")[1])
            stamp = int(message["timestamp"])
        except (KeyError, ValueError, IndexError):
            sender = None
            reason = "malformed"
        if reason is None:
            seen = self.last_seen.get(sender)
            renewal = bool((payload.get("context") or {}).get("renewal"))
            if message.get("schema_version") != "1.0":
                reason = "wrong version"
            elif seen and counter <= seen[0] and stamp <= seen[1]:
                reason = "duplicate or out of order"     # a restarted agent has newer times
            elif now_ms - stamp > self.settings.event_validity_ms:
                reason = "stale"
            elif (not renewal and key in self.last_accepted
                  and stamp - self.last_accepted[key] < self.settings.min_gap_ms):
                reason = "repeated too soon"
        if reason:
            self.counters["filtered"] += 1
            log.info("event %s from %s dropped: %s", name, sender, reason)
            return

        self.last_seen[sender] = (counter, stamp)
        self.last_accepted[key] = stamp
        self.kept[key] = message
        if name == "risk_cleared":
            self.kept.pop(("risk_high", path_id), None)

        if self.state == DEGRADED:
            log.info("DEGRADED: %s (path %s) kept for later", name, path_id)
            out[1].append(self._record("kept", {"event": message}, now_ms))
            return
        if not self.batch:
            self.batch_since = now_ms
        self.batch.append(message)

    # ------------------------------------------------------------------
    # Time
    # ------------------------------------------------------------------
    def tick(self, now_ms):
        out = ([], [])
        self._check_silent_agents(now_ms, out)

        # end of the aggregation window: one call for all the events
        if (self.mode == "event" and self.state == NOMINAL and self.batch
                and now_ms - self.batch_since >= self.settings.window_ms):
            events = [e for e in self._take_batch()
                      if now_ms - e["timestamp"] <= self.settings.event_validity_ms]
            if events:
                self._call("events", events, now_ms, out)

        # no answer in time: try again, then give up ("Lazy Pirate")
        for request_id, call in list(self.pending.items()):
            if request_id not in self.pending:        # cleared by _degrade
                break
            if now_ms - call["sent"] < self.settings.attempt_timeout_ms:
                continue
            if call["tries"] < self.settings.attempts:
                call["tries"] += 1
                call["sent"] = now_ms
                self.counters["retries"] += 1
                self._send(call["request"], now_ms, out)
            else:
                del self.pending[request_id]
                self.counters["timeouts"] += 1
                out[1].append(self._record("timeout", {"request_id": request_id}, now_ms))
                self._degrade("no answer after %d tries" % self.settings.attempts, now_ms, out)

        self._probe(now_ms, out)
        return out

    def _check_silent_agents(self, now_ms, out):
        for agent, (when, ttl, msg_type) in list(self.heard.items()):
            limit = max(ttl, self.settings.silence_floor_ms)
            if agent in self.silent or now_ms - when <= limit:
                continue
            if agent == "L5" and "L3" in self.silent:
                continue                   # L5 only speaks when L3 proposes
            self.silent.add(agent)
            try:
                event = self.builder.agent_silent(agent, now_ms - when, msg_type, now_ms)
            except ValidationError as error:
                log.error("agent_silent rejected by schema.json: %s", error.message)
                continue
            log.warning("agent %s is silent", agent)
            out[1].append(event)
            self._accept(event, now_ms, out)

    def _probe(self, now_ms, out):
        if self.next_probe_ms is not None and now_ms < self.next_probe_ms:
            return
        self.next_probe_ms = now_ms + self.settings.probe_period_ms
        if self.probe is not None:         # the previous probe got no answer
            self.probe_misses += 1
            if self.probe_misses >= self.settings.probe_misses:
                self._degrade("R1 does not answer the probes", now_ms, out)
        message = self.builder.heartbeat(now_ms)
        self.probe = (message["msg_id"], now_ms)
        self.counters["probes"] += 1
        self._send(message, now_ms, out)

    # ------------------------------------------------------------------
    # Answers of R1
    # ------------------------------------------------------------------
    def on_reply(self, reply, now_ms, size=None):
        out = ([], [])
        size = len(json.dumps(reply, separators=(",", ":"))) if size is None else size
        self.counters["bytes_from_r1"] += size

        if reply.get("msg_type") == "HEARTBEAT":
            if self.probe is None or reply.get("in_reply_to") != self.probe[0]:
                return out
            latency = now_ms - self.probe[1]
            self.probe, self.probe_misses = None, 0
            if self.state == DEGRADED and latency <= self.settings.t_slow_ms:
                self._recover(now_ms, out)
            return out

        call = self.pending.pop(reply.get("in_reply_to"), None)
        if call is None:                   # too late, or a second answer to a retry
            self.counters["late"] += 1
            return out
        out[1].append(self._record("response", reply, now_ms, size))
        self._publish_update(reply.get("update"), now_ms, out)

        if self.state == RECOVERY and call["request"]["kind"] == "summary":
            self.state, self.slow_in_a_row = NOMINAL, 0
            log.info("R1 is back: state NOMINAL")
            out[1].append(self._record("state", {"why": "recovered"}, now_ms))
            return out

        if now_ms - call["first"] > self.settings.t_slow_ms:
            self.slow_in_a_row += 1
            if self.slow_in_a_row >= self.settings.slow_count:
                self._degrade("R1 too slow", now_ms, out)
        else:
            self.slow_in_a_row = 0
        return out

    def _publish_update(self, update, now_ms, out):
        if update is None:
            self.counters["acks"] += 1
            return
        if not self.builder.validator.is_valid(update):
            log.error("invalid PARAMS_UPDATE from R1 ignored")
            return
        if update["ttl_ms"] is not None and now_ms - update["timestamp"] > update["ttl_ms"]:
            log.warning("stale PARAMS_UPDATE from R1 ignored")
            return
        self.counters["updates"] += 1
        self.params_version = update["payload"]["params_version"]
        out[1].append(update)

    # ------------------------------------------------------------------
    # States
    # ------------------------------------------------------------------
    def _degrade(self, why, now_ms, out):
        if self.state == DEGRADED:
            return
        self.state = DEGRADED
        self.pending.clear()               # their answers will be ignored
        self.batch = []                    # the events stay in self.kept
        self.slow_in_a_row = 0
        log.warning("state DEGRADED (%s): the local agents continue alone", why)
        out[1].append(self._record("state", {"why": why}, now_ms))

    def active_events(self, now_ms):
        """Events whose condition is probably still true, for the recovery summary."""
        active = []
        for (name, _path), event in self.kept.items():
            if name == "risk_high":
                active.append(event)
            elif name in NO_END_EVENT and now_ms - event["timestamp"] <= self.settings.forget_after_ms:
                active.append(event)
        return sorted(active, key=lambda e: e["timestamp"])

    def _recover(self, now_ms, out):
        self.state = RECOVERY
        log.info("R1 answers again: state RECOVERY, sending the summary")
        out[1].append(self._record("state", {"why": "probe answered"}, now_ms))
        self._call("summary", self.active_events(now_ms), now_ms, out)

    # ------------------------------------------------------------------
    def _take_batch(self):
        events, self.batch = self.batch, []
        return events

    def _call(self, kind, events, now_ms, out):
        self.request_count += 1
        request = {"kind": kind, "request_id": "CALL-%06d" % self.request_count,
                   "events": events, "params_version": self.params_version}
        if kind == "step":                 # systematic variant: current state too
            request["context"] = [
                {"msg_type": t, "path_id": p, "payload": v}
                for (t, p), v in sorted(self.context.items(), key=str)]
        self.pending[request["request_id"]] = {
            "request": request, "first": now_ms, "sent": now_ms, "tries": 1}
        self.counters["calls"] += 1
        self._send(request, now_ms, out)

    def _send(self, message, now_ms, out):
        size = len(json.dumps(message, separators=(",", ":")))
        self.counters["bytes_to_r1"] += size
        out[0].append(message)
        if message.get("msg_type") != "HEARTBEAT":
            out[1].append(self._record("request", message, now_ms, size))

    def _record(self, direction, data, now_ms, size=0):
        """Copy of an exchange for the journal (5.2). Not an agent message."""
        return {"msg_type": "R1_EXCHANGE", "msg_id": "-", "sender": "RELAIS",
                "timestamp": now_ms, "direction": direction, "state": self.state,
                "bytes": size, "data": data}

    def summary_line(self):
        return "state=%s " % self.state + " ".join(
            "%s=%d" % item for item in self.counters.items())


# ======================================================================
# Main loop and offline demonstration
# ======================================================================
def run_forever(relay, duration_s=0, r1_endpoint=config.R1_CONNECT, pub_endpoint=None,
                sub_endpoint=None, cost_log=None, stop_event=None):
    import zmq
    from common import bus

    stop = {"now": False}

    def request_stop(_signum, _frame):
        stop["now"] = True
    if threading.current_thread() is threading.main_thread():
        signal.signal(signal.SIGINT, request_stop)
        signal.signal(signal.SIGTERM, request_stop)

    pub = bus.make_publisher(pub_endpoint or bus.PUBLISH_ENDPOINT)
    sub = bus.make_subscriber(SUBSCRIBED_TOPICS, sub_endpoint or bus.SUBSCRIBE_ENDPOINT)
    dealer = zmq.Context.instance().socket(zmq.DEALER)
    dealer.setsockopt(zmq.LINGER, 0)
    dealer.setsockopt(zmq.SNDHWM, 100)       # never pile up messages for a dead R1
    dealer.connect(r1_endpoint)
    poller = zmq.Poller()
    poller.register(sub, zmq.POLLIN)
    poller.register(dealer, zmq.POLLIN)
    sampler = CostSampler(cost_log)
    time.sleep(0.5)                          # let ZeroMQ connect

    def deliver(out):
        for message in out[0]:
            try:
                dealer.send(json.dumps(message, separators=(",", ":")).encode(), zmq.NOBLOCK)
            except zmq.Again:
                log.debug("R1 unreachable: message not sent")
        for message in out[1]:
            bus.publish(pub, message)

    started = time.monotonic()
    next_report = started + 10
    while not stop["now"]:
        if stop_event is not None and stop_event.is_set():
            break
        if duration_s and time.monotonic() - started >= duration_s:
            break
        poller.poll(int(relay.settings.tick_s * 1000))
        while True:
            message = bus.receive(sub, 0)
            if message is None:
                break
            deliver(relay.on_bus(message, int(time.time() * 1000)))
        while dealer.poll(0):
            raw = dealer.recv()
            try:
                reply = json.loads(raw)
            except ValueError:
                continue
            deliver(relay.on_reply(reply, int(time.time() * 1000), len(raw)))
        deliver(relay.tick(int(time.time() * 1000)))
        sampler.maybe_sample()
        if time.monotonic() >= next_report:
            next_report += 10
            log.info("cost: %s", relay.summary_line())

    log.info("cost: %s", relay.summary_line())
    sampler.close()
    time.sleep(0.2)
    pub.close()
    sub.close()
    dealer.close()


def run_demo():
    """Attack on path 1 then calm, relay and R1 in the same process, no network."""
    from agents.r1.r1_agent import R1Agent
    relay, r1 = Relay(), R1Agent()
    t0 = 1_763_472_031_000
    published = []

    def event(name, number, now):
        return {"schema_version": "1.0", "msg_type": "EVENT", "msg_id": "L1-%06d" % number,
                "sender": "L1", "timestamp": now, "ttl_ms": None, "in_reply_to": None,
                "payload": {"path_id": 1, "rtt": None, "loss": None, "bandwidth": None,
                            "risk": None, "confidence": None, "severity": "high",
                            "decision": None, "event": name, "context": {}}}

    def handle(out, now):
        for message in out[0]:
            handle(relay.on_reply(r1.handle(message, now), now), now)
        for message in out[1]:
            if message["msg_type"] != "R1_EXCHANGE":
                published.append(message)
                print(json.dumps(message, separators=(",", ":")), flush=True)

    for step in range(80):                           # 8 s, one step = 100 ms
        now = t0 + step * 100
        if step == 5:
            handle(relay.on_bus(event("risk_high", 483, now), now), now)
        if step == 60:
            handle(relay.on_bus(event("risk_cleared", 521, now), now), now)
        handle(relay.tick(now), now)
    print("cost: " + relay.summary_line(), file=sys.stderr)
    return published


def main():
    parser = argparse.ArgumentParser(description="R1 relay: filtering, calls, degraded mode")
    parser.add_argument("--mode", choices=["event", "systematic"], default="event")
    parser.add_argument("--r1", default=config.R1_CONNECT, help="address of R1")
    parser.add_argument("--duration", type=float, default=0, help="stop after N seconds (0 = never)")
    parser.add_argument("--no-bus", action="store_true", help="run the offline demo")
    parser.add_argument("--pub", default=None)
    parser.add_argument("--sub", default=None)
    parser.add_argument("--cost-log", default=None, help="CSV with CPU and memory every second")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(name)s %(levelname)s %(message)s", stream=sys.stderr)
    if args.no_bus:
        run_demo()
        return
    run_forever(Relay(mode=args.mode), args.duration, args.r1, args.pub, args.sub, args.cost_log)


if __name__ == "__main__":
    main()
