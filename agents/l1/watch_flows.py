"""Watch the live flows of each path (what L1 sees), without the model or the bus.

    python3 -m agents.l1.watch_flows                       # one line per path every 0.5 s
    python3 -m agents.l1.watch_flows --csv /lab/flows.csv  # also save every flow row

Run it as root in the lab container while lab.py is running. Use it to check
that capture works, that the features look sane (e.g. Max Packet Length should
stay <= ~1500; much bigger means the interfaces merge packets, see README), and
to record flows for a dataset (the same extractor as L1 uses live).
"""
import argparse
import os
import time

from agents.l1 import config
from agents.l1.sources import LabSource


def main():
    parser = argparse.ArgumentParser(description="Print the live flows of each lab path")
    parser.add_argument("--period", type=float, default=0.5)
    parser.add_argument("--duration", type=float, default=0, help="seconds (0 = until Ctrl+C)")
    parser.add_argument("--csv", default=None, help="append every flow row to this CSV")
    parser.add_argument("--label", default=None, help="value written in a 'Label' column of the CSV")
    args = parser.parse_args()

    source = LabSource()
    print("capturing %s (Ctrl+C to stop)" % source.ifaces)
    start = time.time()
    try:
        while not args.duration or time.time() - start < args.duration:
            time.sleep(args.period)
            elapsed = time.time() - start
            windows = source.read_all(list(source.ifaces), elapsed, args.period)
            parts = []
            for pid, df in sorted(windows.items()):
                singles = df.attrs.get("single_packet_flows", {})
                text = "path %d: %3d flows" % (pid, len(df))
                if len(df):
                    text += " (max %6.0f pkt/s, max size %4.0f B)" % (
                        df["Flow Packets/s"].max(), df["Max Packet Length"].max())
                if singles:
                    text += " + single-packet flows %s" % singles
                parts.append(text)
                if args.csv and len(df):
                    out = df.copy()
                    out.insert(0, "path_id", pid)
                    out.insert(0, "timestamp", round(time.time(), 3))
                    if args.label:
                        out["Label"] = args.label
                    out.to_csv(args.csv, mode="a", index=False,
                               header=not os.path.exists(args.csv))
            print("%6.1fs  %s" % (elapsed, "  |  ".join(parts)), flush=True)
    except KeyboardInterrupt:
        pass
    print("packets captured per path:", source.packets_seen())


if __name__ == "__main__":
    main()
