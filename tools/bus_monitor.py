"""Watch the bus: print one line per message, optionally check it against schema.json
and write it to a JSON Lines file (a minimal version of the logging process of report 5.2).

    python3 -m tools.bus_monitor                       # everything
    python3 -m tools.bus_monitor --topics PATH_STATE EVENT --validate --log run1.jsonl
"""
import argparse
import json
import time

from jsonschema import Draft7Validator

from agents.l2 import config
from common import bus


def summary(message):
    """One short human-readable line."""
    payload = message.get("payload", {})
    kind = message.get("msg_type")
    if kind == "PATH_STATE":
        return ("path %s  rtt=%s ms  jitter=%s ms  loss=%s %%  bw=%s Mbit/s  conf=%s  available=%s"
                % (payload.get("path_id"), payload.get("rtt"), payload.get("jitter"),
                   payload.get("loss"), payload.get("bandwidth"), payload.get("confidence"),
                   payload.get("available")))
    if kind == "EVENT":
        return "path %s  EVENT %s  severity=%s  context=%s" % (
            payload.get("path_id"), payload.get("event"), payload.get("severity"),
            json.dumps(payload.get("context"), separators=(",", ":")))
    return json.dumps(payload, separators=(",", ":"))


def main():
    parser = argparse.ArgumentParser(description="Print the messages of the agent bus")
    parser.add_argument("--topics", nargs="*", default=[""],
                        help="msg_types to show (default: all)")
    parser.add_argument("--sub", default=bus.SUBSCRIBE_ENDPOINT)
    parser.add_argument("--validate", action="store_true", help="check each message against schema.json")
    parser.add_argument("--log", default=None, help="append every message to this .jsonl file")
    parser.add_argument("--quiet", action="store_true", help="only write the log, print nothing")
    args = parser.parse_args()

    validator = None
    if args.validate:
        with open(config.SCHEMA_PATH) as f:
            validator = Draft7Validator(json.load(f))

    sock = bus.make_subscriber(args.topics, args.sub)
    log_file = open(args.log, "a") if args.log else None
    print("listening on %s ... (Ctrl+C to stop)" % args.sub)
    try:
        while True:
            message = bus.receive(sock, 500)
            if message is None:
                continue
            line = "%s %-10s %-10s %s" % (time.strftime("%H:%M:%S"), message.get("msg_type"),
                                          message.get("msg_id"), summary(message))
            # R1_EXCHANGE is a journal record of the relay, not an agent message
            if validator is not None and message.get("msg_type") != "R1_EXCHANGE":
                errors = sorted(validator.iter_errors(message), key=lambda e: list(e.path))
                line += "   [schema OK]" if not errors else "   [SCHEMA ERROR: %s]" % errors[0].message
            if not args.quiet:
                print(line, flush=True)
            if log_file:
                # same idea as the report: message + reception time
                log_file.write(json.dumps({"received_at_ms": int(time.time() * 1000),
                                           "message": message}) + "\n")
                log_file.flush()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
