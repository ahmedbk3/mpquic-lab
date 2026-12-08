"""R1 agent: distant coordination (report 5.3 and 5.4).

R1 runs in its own process. It never reads the bus: the relay sends it the
events over a DEALER/ROUTER channel on tcp://, and R1 answers every call with
a PARAMS_UPDATE or with an acknowledgement without change.

Run (from the repository root):
    python3 -m agents.r1.r1_agent                      # waits for the relay
    python3 -m agents.r1.r1_agent --delay-ms 400       # simulate a slow R1
    python3 -m agents.r1.relay --no-bus                # offline demo of both
"""
import argparse
import json
import logging
import signal
import sys
import threading
import time
from collections import OrderedDict

from agents.r1 import config
from agents.r1.cost import CostSampler
from agents.r1.messages import MessageBuilder, ValidationError
from agents.r1.policy import R1Policy

log = logging.getLogger("R1")


class R1Agent:
    """The logic of R1, without any network code (so it is easy to test)."""

    def __init__(self, settings=None):
        self.settings = settings or config.Settings()
        self.policy = R1Policy(self.settings)
        self.builder = MessageBuilder("R1")
        self.replies = OrderedDict()       # request_id -> reply, for retried requests

    def handle(self, request, now_ms=None):
        """One message from the relay -> one answer (or None if it is not understood)."""
        now = int(time.time() * 1000) if now_ms is None else int(now_ms)
        if request.get("msg_type") == "HEARTBEAT":
            return self.builder.heartbeat(now, in_reply_to=request.get("msg_id"))
        request_id = request.get("request_id")
        if request_id is None:
            log.warning("unknown message from the relay ignored")
            return None
        if request_id in self.replies:     # a retry: same answer, nothing done twice
            return self.replies[request_id]

        self.policy.sync_version(request.get("params_version"))
        decision = self.policy.decide(request.get("events") or [], now,
                                      request.get("kind", "events"))
        update = None
        if decision.values is not None:
            try:
                update = self.builder.params_update(
                    decision.version, decision.values, self.settings.ttl_ms,
                    decision.path_id, decision.in_reply_to, now)
            except ValidationError as error:
                log.error("PARAMS_UPDATE rejected by schema.json: %s", error.message)
        if update:
            log.info("%s: version=%d risk_weight=%s lambda=%s (%s)", update["msg_id"],
                     decision.version, decision.values["weights"]["risk"],
                     decision.values["lambda"], decision.reason)
        else:
            log.debug("acknowledged without change (%s)", decision.reason)
        reply = {"in_reply_to": request_id, "update": update, "reason": decision.reason,
                 "t2": now, "t3": int(time.time() * 1000) if now_ms is None else now}
        self.replies[request_id] = reply
        while len(self.replies) > 200:
            self.replies.popitem(last=False)
        return reply


def run_server(agent, listen=config.R1_LISTEN, duration_s=0, delay_ms=0,
               cost_log=None, stop_event=None):
    """Answer the relay until Ctrl+C, SIGTERM, duration_s or stop_event."""
    import zmq

    stop = {"now": False}

    def request_stop(_signum, _frame):
        stop["now"] = True
    if threading.current_thread() is threading.main_thread():
        signal.signal(signal.SIGINT, request_stop)
        signal.signal(signal.SIGTERM, request_stop)

    sock = zmq.Context.instance().socket(zmq.ROUTER)
    sock.setsockopt(zmq.LINGER, 0)
    sock.bind(listen)
    sampler = CostSampler(cost_log)
    log.info("waiting for the relay on %s", listen)
    started = time.monotonic()
    try:
        while not stop["now"]:
            if stop_event is not None and stop_event.is_set():
                break
            if duration_s and time.monotonic() - started >= duration_s:
                break
            sampler.maybe_sample()
            if not sock.poll(100):
                continue
            identity, raw = sock.recv_multipart()
            try:
                request = json.loads(raw)
            except ValueError:
                log.warning("message that is not JSON ignored")
                continue
            if delay_ms:
                time.sleep(delay_ms / 1000.0)
            reply = agent.handle(request)
            if reply is not None:
                sock.send_multipart([identity, json.dumps(reply, separators=(",", ":")).encode()])
    finally:
        sampler.close()
        sock.close()


def main():
    parser = argparse.ArgumentParser(description="R1 agent: distant coordination")
    parser.add_argument("--listen", default=config.R1_LISTEN)
    parser.add_argument("--duration", type=float, default=0, help="stop after N seconds (0 = never)")
    parser.add_argument("--delay-ms", type=int, default=0, help="wait before answering (tests)")
    parser.add_argument("--cost-log", default=None, help="CSV with CPU and memory every second")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(name)s %(levelname)s %(message)s", stream=sys.stderr)
    run_server(R1Agent(), args.listen, args.duration, args.delay_ms, args.cost_log)


if __name__ == "__main__":
    main()
