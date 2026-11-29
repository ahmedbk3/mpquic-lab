"""Fake L1 (RISK), L2 (PATH_STATE), and L3 (PROPOSAL) publisher for testing L5 on the bus.

Run after starting `tools.bus_proxy`, `tools.bus_monitor --validate`, and `agents.l5.l5_agent`:
    python3 -m tools.fake_inputs
    python3 -m tools.fake_inputs --no-path-state    # if real L2 agent is already running
"""
import argparse
import json
import time

from jsonschema import Draft7Validator

from agents.l5 import config
from common import bus


def _envelope(sender, counter, msg_type, now_ms, ttl_ms, payload):
    return {
        "schema_version": "1.0",
        "msg_type": msg_type,
        "msg_id": "%s-%06d" % (sender, counter),
        "sender": sender,
        "timestamp": int(now_ms),
        "ttl_ms": ttl_ms,
        "in_reply_to": None,
        "payload": payload,
    }


def _path_state_msg(counter, path_id, bw, now_ms):
    return _envelope(
        "L2", counter, "PATH_STATE", now_ms, 1500,
        {
            "path_id": path_id,
            "rtt": 12.4 if path_id == 0 else 41.3,
            "loss": 0.3 if path_id == 0 else 4.0,
            "bandwidth": bw,
            "risk": None,
            "confidence": 0.9,
            "severity": None,
            "decision": None,
            "jitter": 1.1 if path_id == 0 else 3.0,
            "available": True,
        },
    )


def _risk_msg(counter, path_id, risk, severity, now_ms):
    return _envelope(
        "L1", counter, "RISK", now_ms, 1500,
        {
            "path_id": path_id,
            "rtt": None,
            "loss": None,
            "bandwidth": None,
            "risk": risk,
            "confidence": 0.81,
            "severity": severity,
            "decision": "degrade" if severity == "high" else "normal",
        },
    )


def _proposal_msg(counter, split_0, split_1, now_ms, params_version=1, ttl_ms=100):
    actions = {"0": "prefer" if split_0 >= split_1 else "normal",
               "1": "degrade" if split_1 <= 20 else "normal"}
    return _envelope(
        "L3", counter, "PROPOSAL", now_ms, ttl_ms,
        {
            "path_id": None,
            "rtt": None,
            "loss": None,
            "bandwidth": None,
            "risk": None,
            "confidence": None,
            "severity": None,
            "decision": None,
            "split": {"0": split_0, "1": split_1},
            "actions": actions,
            "params_version": params_version,
        },
    )


def main():
    parser = argparse.ArgumentParser(description="Publish fake L1/L2/L3 inputs for L5 testing")
    parser.add_argument("--pub", default=bus.PUBLISH_ENDPOINT, help="bus endpoint to publish to")
    parser.add_argument("--delay", type=float, default=0.3, help="delay in seconds between steps")
    parser.add_argument(
        "--no-path-state",
        action="store_true",
        help="do not publish fake PATH_STATE (use when real L2 is running)",
    )
    args = parser.parse_args()

    with open(config.SCHEMA_PATH, encoding="utf-8") as f:
        validator = Draft7Validator(json.load(f))

    pub = bus.make_publisher(args.pub)
    time.sleep(0.5)  # let ZeroMQ connect

    def send(msg):
        validator.validate(msg)
        bus.publish(pub, msg)
        print("sent %-10s %s  %s" % (
            msg["msg_type"], msg["msg_id"],
            json.dumps(msg["payload"], separators=(",", ":"))), flush=True)

    l2_seq = 0
    l1_seq = 0
    l3_seq = 0

    now = int(time.time() * 1000)
    if not args.no_path_state:
        l2_seq += 1
        send(_path_state_msg(l2_seq, 0, 84.2, now))
        l2_seq += 1
        send(_path_state_msg(l2_seq, 1, 6.2, now))

    # Step 1 & 2: move current split from initial 50/50 to 60/40 and clear cooldown.
    for _ in range(2):
        l3_seq += 1
        send(_proposal_msg(l3_seq, 60, 40, int(time.time() * 1000)))
        time.sleep(args.delay)

    # High risk on path 1 (annex B.1 values: risk=0.62, severity=high).
    l1_seq += 1
    send(_risk_msg(l1_seq, 1, 0.62, "high", int(time.time() * 1000)))
    time.sleep(args.delay)

    # Step 3: Report example PROPOSAL 90/10 -> L5 should reply VERDICT corrected 80/20.
    l3_seq += 1
    send(_proposal_msg(l3_seq, 90, 10, int(time.time() * 1000)))
    time.sleep(0.2)
    pub.close()


if __name__ == "__main__":
    main()
