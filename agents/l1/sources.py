"""Where the flows of each path come from.

ReplaySource : flows taken from the TEST part of merged.csv (never used for
               training), replayed as if they were live. Works without Mininet.
               Scenario (repeats every 60 s), on the attacked path only:
                 0-15 s normal, 15-30 s UDP flood, 30-45 s normal,
                 45-46 s one isolated burst (false-positive test), 46-60 s normal.
               The other path always carries normal traffic.
DatasetReplaySource : flows recorded IN THE MININET LAB by dataset.py / build_dataset.py
               (results/dataset/<run>/flows.csv: the 22 features + path_id + timestamp
               + labels). They are replayed in their real time order (optionally faster),
               on the path where they were captured, and loop at the end of the file.
               The ground truth of each window (attack family or benign) is attached
               to the window, so the dashboard can compare it with L1's decision.
LabSource    : flows of the real Mininet lab (live capture + CICFlowMeter features).

Every source sets two attributes on each window DataFrame (df.attrs):
  "single_packet_flows" : {protocol: count} (live capture only)
  "ground_truth"        : attack family seen in the window, "benign", or absent if unknown
"""
import numpy as np
import pandas as pd

from agents.l1 import config


class ReplaySource:
    def __init__(self, data_csv, attacked_path=1, attack_family="flood_udp",
                 benign_per_s=200, attack_per_s=100, seed=42):
        from sklearn.model_selection import train_test_split
        cols = config.FEATURES + ["Protocol", "Label", "family", "is_attack", "source"]
        df = pd.read_csv(data_csv, usecols=lambda c: c in cols, low_memory=False)
        _, test = train_test_split(df, test_size=0.2, random_state=seed,
                                   stratify=df["source"] + "_" + df["Label"])
        self.benign = test[test["is_attack"] == 0].reset_index(drop=True)
        self.attack = test[test["family"] == attack_family].reset_index(drop=True)
        if self.attack.empty:
            raise ValueError("no test flows of family %r in %s" % (attack_family, data_csv))
        self.attacked_path = attacked_path
        self.attack_family = attack_family
        self.benign_per_s = benign_per_s
        self.attack_per_s = attack_per_s
        self.rng = np.random.default_rng(seed)

    @staticmethod
    def under_attack(t):
        t = t % 60
        return 15 <= t < 30 or 45 <= t < 46

    def _pick(self, pool, n):
        return pool.iloc[self.rng.integers(0, len(pool), n)]

    name = "replay"

    def read_all(self, path_ids, elapsed_s, period_s):
        """Flows seen on each path during the window ending at elapsed_s."""
        windows = {}
        for pid in path_ids:
            parts = [self._pick(self.benign, int(self.benign_per_s * period_s))]
            attacked = pid == self.attacked_path and self.under_attack(elapsed_s - period_s / 2)
            if attacked:
                parts.append(self._pick(self.attack, int(self.attack_per_s * period_s)))
            windows[pid] = pd.concat(parts, ignore_index=True)
            windows[pid].attrs["ground_truth"] = self.attack_family if attacked else "benign"
        return windows


class DatasetReplaySource:
    """Replays flows recorded in the Mininet lab (build_dataset.py output), in time order.

    A flow is delivered in the window that contains its timestamp (the flow start, as
    written by build_dataset.py), on the path where it was captured. `speed` > 1 plays
    the recording faster (speed 2 = a 10-minute run replayed in 5 minutes). At the end
    of the recording the replay starts again from the beginning.
    """

    name = "dataset"

    def __init__(self, flows_csv, speed=1.0, start_s=0.0):
        cols = config.FEATURES + ["Protocol", "path_id", "timestamp", "Label", "family",
                                  "is_attack", "run_id"]
        df = pd.read_csv(flows_csv, usecols=lambda c: c in cols, low_memory=False)
        missing = [c for c in config.FEATURES + ["path_id", "timestamp"] if c not in df.columns]
        if missing:
            raise ValueError("%s is not a lab flows.csv (missing columns %s)" % (flows_csv, missing))
        if df.empty:
            raise ValueError("no flows in %s" % flows_csv)
        if "Protocol" not in df.columns:
            df["Protocol"] = 6
        if "is_attack" not in df.columns:
            df["is_attack"] = 0
        if "family" not in df.columns:
            df["family"] = np.where(df["is_attack"] == 1, "attack", "benign")
        # merged files hold several runs one after the other: put the runs end to end
        # (each run keeps its own time line) so the replay does not jump between them.
        df = df.sort_values(["run_id", "timestamp"] if "run_id" in df.columns else ["timestamp"])
        if "run_id" in df.columns:
            offset, rel = 0.0, []
            for _run, part in df.groupby("run_id", sort=False):
                t = part["timestamp"] - part["timestamp"].min()
                rel.append(t + offset)
                offset += float(t.max()) + 5.0      # 5 s gap between two runs
            df["t_rel"] = pd.concat(rel)
        else:
            df["t_rel"] = df["timestamp"] - df["timestamp"].min()
        self.flows = df.sort_values("t_rel").reset_index(drop=True)
        self.times = self.flows["t_rel"].to_numpy()
        self.duration = float(self.times[-1]) + 1.0
        self.speed = float(speed)
        self.start_s = float(start_s)
        self.runs = list(df["run_id"].unique()) if "run_id" in df.columns else []

    def position(self, elapsed_s):
        """Time in the recording (seconds) that corresponds to elapsed_s of replay."""
        return (self.start_s + elapsed_s * self.speed) % self.duration

    def read_all(self, path_ids, elapsed_s, period_s):
        end = self.position(elapsed_s)
        start = end - period_s * self.speed
        if start >= 0:
            lo, hi = np.searchsorted(self.times, [start, end])
            chunk = self.flows.iloc[lo:hi]
        else:   # the window wraps around the end of the recording
            lo = np.searchsorted(self.times, start + self.duration)
            hi = np.searchsorted(self.times, end)
            chunk = pd.concat([self.flows.iloc[lo:], self.flows.iloc[:hi]])
        windows = {}
        for pid in path_ids:
            flows = chunk[chunk["path_id"] == pid].reset_index(drop=True)
            attacks = flows.loc[flows["is_attack"] == 1, "family"]
            flows.attrs["ground_truth"] = (attacks.value_counts().index[0]
                                           if len(attacks) else "benign")
            flows.attrs["replay_position_s"] = round(end, 1)
            windows[pid] = flows
        return windows


class LabSource:
    """Live flows from the running Mininet lab.

    One capture thread per path reads every packet of the switch port facing h2
    (config.LAB_IFACES) and updates the flow statistics (agents/l1/flows.py).
    Every period, read_all() returns the current 22 features of the flows that
    had packets during the period, plus the number of single-packet flows.
    Must run as root in the SAME container as lab.py (the switch ports live there).
    """

    name = "lab"

    def __init__(self, ifaces=None):
        import os
        from agents.l1.flows import Capture, FlowTable
        self.ifaces = dict(ifaces or config.LAB_IFACES)
        missing = [i for i in self.ifaces.values() if not os.path.exists("/sys/class/net/%s" % i)]
        if missing:
            raise RuntimeError("interface(s) %s not found. Is lab.py running in THIS container? "
                               "(start it with --cli, then: docker exec -it lab bash)" % missing)
        self.tables = {pid: FlowTable() for pid in self.ifaces}
        self.captures = [Capture(iface, self.tables[pid]) for pid, iface in self.ifaces.items()]
        for c in self.captures:
            c.start()

    def read_all(self, path_ids, elapsed_s, period_s):
        import time
        now = time.time()
        windows = {}
        for pid in path_ids:
            if pid in self.tables:
                windows[pid], _singles = self.tables[pid].window(now)
        return windows

    def packets_seen(self):
        return {pid: t.packets for pid, t in self.tables.items()}
