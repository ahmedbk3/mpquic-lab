"""Cost of the coordination with R1 (report 5.6), computed from a journal.

    python3 -m tools.r1_cost /tmp/mpquic-logs/bus.jsonl
"""
import argparse
import csv
import json
import os


def mean(values):
    return sum(values) / len(values) if values else None


def analyse(records):
    """records: the lines of the journal, as dicts {received_at_ms, message}."""
    r = {"events_emitted": 0, "calls": 0, "retries": 0, "updates": 0, "acks": 0,
         "timeouts": 0, "bytes_to_r1": 0, "bytes_from_r1": 0}
    seen_calls = set()
    proposals, verdict_delay, latencies, open_updates = [], [], [], []
    proposal_time, first_event = {}, {}
    for line in records:
        at, m = line["received_at_ms"], line["message"]
        kind = m.get("msg_type")
        if kind == "EVENT":
            r["events_emitted"] += 1
        elif kind == "PROPOSAL":
            proposals.append(at)
            proposal_time[m["msg_id"]] = at
            version = m["payload"]["params_version"]
            for item in list(open_updates):            # t4: L3 uses the new version
                if version == item[0]:
                    latencies.append(at - item[1])
                    open_updates.remove(item)
        elif kind == "VERDICT" and m.get("in_reply_to") in proposal_time:
            verdict_delay.append(at - proposal_time.pop(m["in_reply_to"]))
        elif kind == "R1_EXCHANGE":
            data, direction = m["data"], m["direction"]
            if direction == "request":
                r["bytes_to_r1"] += m["bytes"]
                if data["request_id"] in seen_calls:
                    r["retries"] += 1
                else:
                    seen_calls.add(data["request_id"])
                    r["calls"] += 1
                    first_event[data["request_id"]] = min(          # t1
                        [e["timestamp"] for e in data["events"]], default=None)
            elif direction == "response":
                r["bytes_from_r1"] += m["bytes"]
                update = data.get("update")
                r["updates" if update else "acks"] += 1
                t1 = first_event.pop(data["in_reply_to"], None)
                if update and t1 is not None:
                    open_updates.append((update["payload"]["params_version"], t1))
            elif direction == "timeout":
                r["timeouts"] += 1
    if records:
        minutes = max(1, records[-1]["received_at_ms"] - records[0]["received_at_ms"]) / 60000.0
        r["duration_s"] = round(minutes * 60, 1)
        r["calls_per_minute"] = round(r["calls"] / minutes, 1)
    r["latency_t4_t1_ms"] = mean(latencies)
    r["decision_step_ms"] = mean([b - a for a, b in zip(proposals, proposals[1:])])
    r["proposal_to_verdict_ms"] = mean(verdict_delay)
    return r


def main():
    parser = argparse.ArgumentParser(description="Cost of R1 from a journal (report 5.6)")
    parser.add_argument("journal")
    args = parser.parse_args()
    with open(args.journal, encoding="utf-8") as f:
        records = [json.loads(line) for line in f if line.endswith("\n")]
    for key, value in analyse(records).items():
        if isinstance(value, float):
            value = round(value, 1)
        print("%-24s %s" % (key, value))
    print("(bytes: calls and answers only; the relay's own counters also include HEARTBEAT)")
    folder = os.path.dirname(os.path.abspath(args.journal))
    for name in ("cost_r1.csv", "cost_relay.csv"):
        path = os.path.join(folder, name)
        if os.path.exists(path):
            with open(path) as f:
                rows = list(csv.DictReader(f))[1:]      # the first sample is meaningless
            if rows:
                print("%-24s CPU %.2f %%, memory %.0f MB" % (
                    name[5:-4], mean([float(x["cpu_percent"]) for x in rows]),
                    max(float(x["rss_mb"]) for x in rows)))


if __name__ == "__main__":
    main()
