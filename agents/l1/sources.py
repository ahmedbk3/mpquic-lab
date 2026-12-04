"""Where the flows of each path come from.

ReplaySource : flows taken from the TEST part of merged.csv (never used for
               training), replayed as if they were live. Works without Mininet.
               Scenario (repeats every 60 s), on the attacked path only:
                 0-15 s normal, 15-30 s UDP flood, 30-45 s normal,
                 45-46 s one isolated burst (false-positive test), 46-60 s normal.
               The other path always carries normal traffic.
LabSource    : flows of the real Mininet lab (capture + CICFlowMeter). Next step.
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
        self.benign_per_s = benign_per_s
        self.attack_per_s = attack_per_s
        self.rng = np.random.default_rng(seed)

    @staticmethod
    def under_attack(t):
        t = t % 60
        return 15 <= t < 30 or 45 <= t < 46

    def _pick(self, pool, n):
        return pool.iloc[self.rng.integers(0, len(pool), n)]

    def read_all(self, path_ids, elapsed_s, period_s):
        """Flows seen on each path during the window ending at elapsed_s."""
        windows = {}
        for pid in path_ids:
            parts = [self._pick(self.benign, int(self.benign_per_s * period_s))]
            if pid == self.attacked_path and self.under_attack(elapsed_s - period_s / 2):
                parts.append(self._pick(self.attack, int(self.attack_per_s * period_s)))
            windows[pid] = pd.concat(parts, ignore_index=True)
        return windows


class LabSource:
    """Live flows from the running Mininet lab.

    One capture thread per path reads every packet of the switch port facing h2
    (config.LAB_IFACES) and updates the flow statistics (agents/l1/flows.py).
    Every period, read_all() returns the current 22 features of the flows that
    had packets during the period, plus the number of single-packet flows.
    Must run as root in the SAME container as lab.py (the switch ports live there).
    """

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
