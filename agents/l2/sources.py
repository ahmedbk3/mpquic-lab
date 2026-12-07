"""Where the raw measurements come from.

Every source has ONE method:
    read_all(path_ids, now_ms) -> {path_id: Sample or None}
so the agent does not care where the numbers come from.

  SimulatedSource : invented numbers + scripted incidents (tests, demo, no network).
  LabSource       : the Mininet lab of S3. RTT/loss by ping, bandwidth from OVS counters.
  PicoquicSource  : placeholder, to write when S6 (Multipath QUIC) is ready.

Report section 4.2 says RTT and loss should come from the QUIC statistics.
Multipath picoquic is not available yet (S6), so LabSource measures the path
itself with ping.  When S6 is ready, only this file changes.
"""
import random
import re
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor

from agents.l2 import config
from agents.l2.path_stats import Sample


# ======================================================================
# 1. Simulated source
# ======================================================================
class SimulatedSource:
    """Fake measurements with scripted incidents.

    A scenario is a list of (start_s, end_s, path_id, kind) where kind is:
      "degrade" : loss 6 % and RTT x1.8             -> should give path_degraded
      "outage"  : no measurement at all             -> should give path_down
      "idle"    : path without traffic (no RTT)     -> no event, confidence falls
      "stale"   : measurement 5 s old               -> treated as absent
    """
    # normal behaviour of each path: (rtt ms, loss %, bandwidth Mbit/s)
    BASE = {0: (12.0, 0.3, 84.0), 1: (25.0, 0.5, 40.0)}

    DEFAULT_SCENARIO = [
        (10, 20, 1, "degrade"),
        (25, 32, 0, "outage"),
        (40, 46, 1, "idle"),
        (50, 53, 1, "stale"),
    ]

    def __init__(self, scenario=None, seed=1):
        self.scenario = self.DEFAULT_SCENARIO if scenario is None else scenario
        self.random = random.Random(seed)    # fixed seed: same numbers at each run
        self.start_ms = None

    def read_all(self, path_ids, now_ms):
        if self.start_ms is None:
            self.start_ms = now_ms
        t = (now_ms - self.start_ms) / 1000.0     # seconds since the start
        return {pid: self._read_one(pid, now_ms, t) for pid in path_ids}

    def _incident(self, path_id, t):
        for start, end, pid, kind in self.scenario:
            if pid == path_id and start <= t < end:
                return kind
        return None

    def _read_one(self, path_id, now_ms, t):
        base_rtt, base_loss, base_bw = self.BASE[path_id]
        kind = self._incident(path_id, t)

        if kind == "outage":
            return None
        if kind == "idle":
            return Sample(path_id, now_ms, rtt_ms=None, loss_pct=None,
                          bandwidth_mbps=0.0, idle=True)

        rtt = max(0.1, base_rtt + self.random.gauss(0, base_rtt * 0.05))
        loss = max(0.0, base_loss + self.random.gauss(0, 0.1))
        bandwidth = max(0.0, base_bw + self.random.gauss(0, base_bw * 0.03))
        if kind == "degrade":
            rtt *= 1.8
            loss = 6.0 + self.random.gauss(0, 0.3)
        timestamp = now_ms - 5000 if kind == "stale" else now_ms
        return Sample(path_id, timestamp, rtt_ms=rtt, loss_pct=loss, bandwidth_mbps=bandwidth)


# ======================================================================
# 2. Lab source (Mininet + Open vSwitch)
# ======================================================================
def parse_ping_rtt(output):
    """RTT in ms from the output of `ping -c 1`, or None if no reply."""
    match = re.search(r"time[=<]([\d.]+)\s*ms", output)
    return float(match.group(1)) if match else None


def parse_dump_ports(output):
    """Byte counters from `ovs-ofctl dump-ports BRIDGE`.

    Returns {port_name: (rx_bytes, tx_bytes)}.  Example of the text parsed:
        port  "sA-eth1": rx pkts=10, bytes=840, drop=0, ...
                         tx pkts=12, bytes=1008, drop=0, ...
    """
    ports = {}
    pattern = re.compile(
        r'port\s+"?([^":\s]+)"?:\s*rx pkts=[^,]+,\s*bytes=(\d+).*?'
        r'\n\s*tx pkts=[^,]+,\s*bytes=(\d+)', re.S)
    for name, rx, tx in pattern.findall(output):
        ports[name] = (int(rx), int(tx))
    return ports


def parse_ovs_statistics(output):
    """(rx_bytes, tx_bytes) from `ovs-vsctl get Interface PORT statistics`, or None.

    Example of the text parsed:  {collisions=0, rx_bytes=840, rx_packets=10, tx_bytes=1008, ...}
    """
    rx = re.search(r"rx_bytes=(\d+)", output)
    tx = re.search(r"tx_bytes=(\d+)", output)
    if rx and tx:
        return int(rx.group(1)), int(tx.group(1))
    return None


class LabSource:
    """Measures the two paths of the Mininet lab.

    * RTT: one `ping` per period and per path, sent from h1 (inside its namespace).
    * Loss: % of unanswered pings among the last `loss_window` pings.
    * Bandwidth: Open vSwitch byte counters of the port facing h1 (both
      directions added), difference between two periods divided by the elapsed time.
    * Validated by QUIC: always True here (there is no QUIC connection to ask).
    """
    def __init__(self, settings=None, lab_host=None):
        # `lab_host` can be replaced by a fake object in the tests.
        if lab_host is None:
            from common import lab_host   # imported here: other sources do not need it
        self.lab_host = lab_host
        self.settings = settings or config.Settings()
        self.clock = time.monotonic   # replaced by a fake clock in the tests
        self.windows = {}        # path_id -> last probe results (1 = lost, 0 = answered)
        self.lost_in_a_row = {}  # path_id -> number of probes lost one after the other
        self.last_bytes = {}     # path_id -> (time, total bytes) at the previous period
        self.pool = ThreadPoolExecutor(max_workers=len(config.PATH_IDS))
        lab_host.find_host_pid(config.PROBE_HOST)   # fail early with a clear message

    def read_all(self, path_ids, now_ms):
        # Probe all paths at the same time so a slow path does not delay the others.
        # A probe that takes longer than 90 % of the period counts as lost.
        timeout = 0.9 * self.settings.period_s
        rtts = list(self.pool.map(lambda pid: self._probe(pid, timeout), path_ids))

        samples = {}
        for pid, rtt in zip(path_ids, rtts):
            window = self.windows.setdefault(pid, deque(maxlen=self.settings.loss_window))
            in_a_row = self.lost_in_a_row.get(pid, 0)
            if rtt is None:
                in_a_row += 1
            else:
                if in_a_row >= self.settings.missed_limit:
                    # The path was down and answers again: forget the probes lost
                    # during the outage, otherwise the path comes back with a huge
                    # loss % that takes 50 periods to disappear.
                    window.clear()
                in_a_row = 0
            self.lost_in_a_row[pid] = in_a_row
            window.append(0 if rtt is not None else 1)
            loss = None                       # too few probes to give a percentage
            if len(window) >= self.settings.loss_min_probes:
                loss = 100.0 * sum(window) / len(window)
            samples[pid] = Sample(pid, now_ms, rtt_ms=rtt, loss_pct=loss,
                                  bandwidth_mbps=self._bandwidth(pid), validated=True)
        return samples

    def _probe(self, path_id, timeout):
        src, dst = config.PATH_ADDRESSES[path_id]
        try:
            _code, output = self.lab_host.run_in_host(
                config.PROBE_HOST, ["ping", "-n", "-c", "1", "-W", "1", "-I", src, dst],
                timeout=timeout)
        except RuntimeError:
            return None      # h1 not found (lab restarting): counts as a lost probe
        return parse_ping_rtt(output)

    def _bandwidth(self, path_id):
        """Mbit/s on the path since the previous call (None on the first call)."""
        bridge = config.OVS_BRIDGES[path_id]
        port = config.OVS_H1_PORTS[path_id]

        # 1st choice: the statistics of the interface (simple, stable format)
        _code, output = self.lab_host.run_local(
            ["ovs-vsctl", "--timeout=1", "get", "Interface", port, "statistics"], timeout=2.0)
        counters = parse_ovs_statistics(output)
        # 2nd choice: the OpenFlow port counters of the bridge
        if counters is None:
            _code, output = self.lab_host.run_local(
                ["ovs-ofctl", "-O", "OpenFlow13", "dump-ports", bridge], timeout=2.0)
            counters = parse_dump_ports(output).get(port)
        if counters is None:
            return None                       # port name wrong? see config.OVS_H1_PORTS
        total = sum(counters)
        now = self.clock()
        previous = self.last_bytes.get(path_id)
        self.last_bytes[path_id] = (now, total)
        if previous is None or now <= previous[0]:
            return None
        delta = max(0, total - previous[1])   # max(): counters can restart at 0
        return delta * 8 / (now - previous[0]) / 1e6


# ======================================================================
# 3. Picoquic source (to do with S6)
# ======================================================================
class PicoquicSource:
    """Placeholder.  To write when S6 (multipath picoquic) is ready.

    It must return, for each path_id, a Sample with:
      rtt_ms and loss_pct from the QUIC connection statistics,
      validated = True once QUIC has validated the path,
      idle = True when the path carried no data during the period.
    The bandwidth can keep coming from the Open vSwitch counters
    (reuse LabSource._bandwidth).
    """
    def __init__(self, *args, **kwargs):
        raise NotImplementedError(
            "PicoquicSource is not written yet: it depends on S6. "
            "Ask the S6 owner how RTT and loss are exposed (log, qlog, API).")
