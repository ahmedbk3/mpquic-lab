"""Fake inputs publisher for testing agents on the ZeroMQ bus.

Modes:
  --mode l5 : default standalone L5 test (PATH_STATE + 60/40 + RISK + 90/10 -> 80/20)
  --mode l1 : scripted fake L1 for E2E (L2 sim + L4 + L3 + L5):
              publishes RISK low -> high on path 1 (+ EVENT risk_high)
              -> low again (+ EVENT risk_cleared)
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


def _risk_msg(counter, path_id, risk, severity, now_ms, ttl_ms=1500):
    return _envelope(
        "L1", counter, "RISK", now_ms, ttl_ms,
        {
            "path_id": path_id,
            "rtt": None,
            "loss": None,
            "bandwidth": None,
            "risk": risk,
            "confidence": 0.85,
            "severity": severity,
            "decision": "degrade" if severity == "high" else "normal",
            "source": "fake",   # lets the dashboard tell the scripted L1 from the real one
        },
    )


def _risk_event(counter, path_id, risk, now_ms, name="risk_high", severity="high", renewal=False):
    return _envelope(
        "L1", counter, "EVENT", now_ms, None,
        {
            "path_id": path_id,
            "rtt": None,
            "loss": None,
            "bandwidth": None,
            "risk": None,
            "confidence": None,
            "severity": severity,
            "decision": None,
            "event": name,
            "context": {
                "path_state": None,
                "risk": {"risk": risk, "confidence": 0.85},
                "renewal": renewal,
            },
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


def run_l5_demo(send, delay, no_path_state):
    l2_seq = 0
    l1_seq = 0
    l3_seq = 0

    now = int(time.time() * 1000)
    if not no_path_state:
        l2_seq += 1
        send(_path_state_msg(l2_seq, 0, 84.2, now))
        l2_seq += 1
        send(_path_state_msg(l2_seq, 1, 6.2, now))

    for _ in range(2):
        l3_seq += 1
        send(_proposal_msg(l3_seq, 60, 40, int(time.time() * 1000)))
        time.sleep(delay)

    l1_seq += 1
    send(_risk_msg(l1_seq, 1, 0.62, "high", int(time.time() * 1000)))
    time.sleep(delay)

    l3_seq += 1
    send(_proposal_msg(l3_seq, 90, 10, int(time.time() * 1000)))


def run_l1_script(send, period_s, low_s, high_s, recover_s):
    """Publish scripted L1 RISK: low -> high on path 1 -> low again."""
    seq = 0
    ttl_ms = int(round(period_s * 1000 * 3))
    phases = [
        ("low", low_s, 0.05, "low"),
        ("high", high_s, 0.62, "high"),
        ("recover", recover_s, 0.05, "low"),
    ]
    for name, dur_s, r1, sev1 in phases:
        ticks = max(1, int(round(dur_s / period_s)))
        for idx in range(ticks):
            now = int(time.time() * 1000)
            seq += 1
            send(_risk_msg(seq, 0, 0.05, "low", now, ttl_ms=ttl_ms))
            seq += 1
            send(_risk_msg(seq, 1, r1, sev1, now, ttl_ms=ttl_ms))
            if name == "high" and idx % max(1, int(round(1.5 / period_s))) == 0:
                seq += 1        # every 1.5 s while the attack lasts: renewal (report 5.4)
                send(_risk_event(seq, 1, r1, now, renewal=idx > 0))
            if name == "recover" and idx == 0:
                seq += 1
                send(_risk_event(seq, 1, r1, now, name="risk_cleared", severity="low"))
            time.sleep(period_s)


def main():
    parser = argparse.ArgumentParser(description="Publish fake inputs on the ZeroMQ bus")
    parser.add_argument("--mode", choices=["l5", "l1"], default="l5",
                        help="l5: standalone L5 demo; l1: scripted fake L1 for E2E")
    parser.add_argument("--pub", default=bus.PUBLISH_ENDPOINT, help="bus endpoint to publish to")
    parser.add_argument("--delay", type=float, default=0.3, help="delay in seconds (mode=l5)")
    parser.add_argument("--period", type=float, default=0.5, help="RISK period in seconds (mode=l1)")
    parser.add_argument("--low-s", type=float, default=2.5, help="initial low-risk phase (mode=l1)")
    parser.add_argument("--high-s", type=float, default=3.5, help="high-risk phase on path 1 (mode=l1)")
    parser.add_argument("--recover-s", type=float, default=3.0, help="recovery low-risk phase (mode=l1)")
    parser.add_argument(
        "--no-path-state",
        action="store_true",
        help="do not publish fake PATH_STATE (mode=l5 when real L2 is running)",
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

    if args.mode == "l1":
        run_l1_script(send, args.period, args.low_s, args.high_s, args.recover_s)
    else:
        run_l5_demo(send, args.delay, args.no_path_state)

    time.sleep(0.2)
    pub.close()


if __name__ == "__main__":
    main()
