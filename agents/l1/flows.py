"""Live flow features for L1: packets -> flows -> the 22 CICFlowMeter features.

Why not run CICFlowMeter itself? It writes a flow only when the flow ENDS
(or after 120 s). A flood is often one long flow, so L1 would see it far too
late. Here every flow keeps running statistics and, every period, L1 reads
the CURRENT features of the flows that had packets during that period.

Definitions follow CICFlowMeter (the tool that produced the training data):
* a flow = packets with the same (IP, port, IP, port, protocol), both directions;
  "forward" is the direction of the first packet seen;
* lengths are PAYLOAD bytes (TCP/UDP data, headers excluded);
* times in microseconds, rates per second, standard deviations with n-1;
* a flow ends after 5 s without packets (activity timeout) or 120 s in total.
* Flag counts: FLAG_MODE "binary" (1 if at least one packet has the flag) or
  "count". Check which one matches the training data (see README).

Flows with a single packet have a duration of 0: CICFlowMeter gives them
infinite rates and those rows were removed from the training data, so the
model has never seen them. They are NOT scored; they are counted separately
(per protocol) so L1 can still react to a burst of them (random-port floods).
"""
import math
import socket
import struct
import threading
import time

import pandas as pd

from agents.l1 import config

FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10


def parse_frame(frame):
    """Ethernet frame -> (src, dst, sport, dport, proto, payload_len, tcp_flags), or None."""
    if len(frame) < 34:
        return None
    off = 14
    eth_type = frame[12:14]
    if eth_type == b"\x81\x00":                     # VLAN tag
        eth_type, off = frame[16:18], 18
    if eth_type != b"\x08\x00":                     # IPv4 only
        return None
    ihl = (frame[off] & 0x0F) * 4
    total_len = struct.unpack("!H", frame[off + 2:off + 4])[0]
    proto = frame[off + 9]
    src = socket.inet_ntoa(frame[off + 12:off + 16])
    dst = socket.inet_ntoa(frame[off + 16:off + 20])
    l4 = off + ihl
    if proto == 6:
        if len(frame) < l4 + 14:
            return None
        sport, dport = struct.unpack("!HH", frame[l4:l4 + 4])
        data_off = (frame[l4 + 12] >> 4) * 4
        flags = frame[l4 + 13]
        payload = total_len - ihl - data_off
    elif proto == 17:
        if len(frame) < l4 + 8:
            return None
        sport, dport, udp_len = struct.unpack("!HHH", frame[l4:l4 + 6])
        flags = 0
        payload = udp_len - 8
    else:
        return None
    return src, dst, sport, dport, proto, max(payload, 0), flags


def _std(n, total, squares):
    if n < 2:
        return 0.0
    return math.sqrt(max(0.0, (squares - total * total / n) / (n - 1)))


class FlowStats:
    """Running statistics of one flow (no packet list kept: constant memory)."""
    __slots__ = ("proto", "first", "last", "n", "lsum", "lsq", "lmax",
                 "fn", "fbytes", "bn", "bbytes",
                 "iat_n", "iat_sum", "iat_sq", "iat_max", "f_last", "fiat_n", "fiat_sum",
                 "syn", "ack", "rst", "window_packets")

    def __init__(self, ts, proto):
        self.proto = proto
        self.first = self.last = ts
        self.n = self.fn = self.bn = 0
        self.lsum = self.lsq = 0.0
        self.lmax = 0
        self.fbytes = self.bbytes = 0
        self.iat_n = 0
        self.iat_sum = self.iat_sq = self.iat_max = 0.0
        self.f_last = None
        self.fiat_n = 0
        self.fiat_sum = 0.0
        self.syn = self.ack = self.rst = 0
        self.window_packets = 0

    def add(self, ts, forward, length, flags):
        if ts < self.last:                   # never go back in time (re-segmented blocks)
            ts = self.last
        if self.n:
            iat = (ts - self.last) * 1e6
            self.iat_n += 1
            self.iat_sum += iat
            self.iat_sq += iat * iat
            self.iat_max = max(self.iat_max, iat)
        self.n += 1
        self.lsum += length
        self.lsq += length * length
        self.lmax = max(self.lmax, length)
        if forward:
            self.fn += 1
            self.fbytes += length
            if self.f_last is not None:
                self.fiat_n += 1
                self.fiat_sum += (ts - self.f_last) * 1e6
            self.f_last = ts
        else:
            self.bn += 1
            self.bbytes += length
        self.syn += bool(flags & SYN)
        self.ack += bool(flags & ACK)
        self.rst += bool(flags & RST)
        self.last = ts
        self.window_packets += 1

    def features(self, flag_mode="binary"):
        dur_us = (self.last - self.first) * 1e6
        dur_s = dur_us / 1e6
        flag = (lambda c: int(c > 0)) if flag_mode == "binary" else (lambda c: c)
        return {
            "Flow Packets/s": self.n / dur_s,
            "Flow Bytes/s": (self.fbytes + self.bbytes) / dur_s,
            "Fwd Packets/s": self.fn / dur_s,
            "Bwd Packets/s": self.bn / dur_s,
            "Flow Duration": dur_us,
            "Total Fwd Packets": self.fn,
            "Total Backward Packets": self.bn,
            "Total Length of Fwd Packets": self.fbytes,
            "Total Length of Bwd Packets": self.bbytes,
            "Down/Up Ratio": self.bn // self.fn if self.fn else 0,
            "Packet Length Mean": self.lsum / self.n,
            "Packet Length Std": _std(self.n, self.lsum, self.lsq),
            "Max Packet Length": self.lmax,
            "Fwd Packet Length Mean": self.fbytes / self.fn if self.fn else 0.0,
            "Bwd Packet Length Mean": self.bbytes / self.bn if self.bn else 0.0,
            "Flow IAT Mean": self.iat_sum / self.iat_n if self.iat_n else 0.0,
            "Flow IAT Std": _std(self.iat_n, self.iat_sum, self.iat_sq),
            "Flow IAT Max": self.iat_max,
            "Fwd IAT Mean": self.fiat_sum / self.fiat_n if self.fiat_n else 0.0,
            "SYN Flag Count": flag(self.syn),
            "ACK Flag Count": flag(self.ack),
            "RST Flag Count": flag(self.rst),
            "Protocol": self.proto,
        }


class FlowTable:
    """All the flows seen on ONE path. Thread-safe: capture threads add packets,
    the agent reads one window per period."""

    def __init__(self, flag_mode=None, idle_timeout=None, active_timeout=None):
        self.flag_mode = flag_mode or config.FLAG_MODE
        self.idle = idle_timeout or config.IDLE_TIMEOUT_S
        self.active = active_timeout or config.ACTIVE_TIMEOUT_S
        self.flows = {}
        self.lock = threading.Lock()
        self.packets = 0

    def add_packet(self, ts, src, dst, sport, dport, proto, length, flags):
        key = (src, sport, dst, dport, proto)
        with self.lock:
            self.packets += 1
            flow, forward = self.flows.get(key), True
            if flow is None:
                key = (dst, dport, src, sport, proto)
                flow, forward = self.flows.get(key), False
            if flow is not None and (ts - flow.last > self.idle or ts - flow.first > self.active):
                del self.flows[key]          # this flow is over: a new one starts
                flow = None
            if flow is None:
                key, forward = (src, sport, dst, dport, proto), True
                flow = self.flows[key] = FlowStats(ts, proto)
            flow.add(ts, forward, length, flags)

    def window(self, now):
        """Features of the flows that had packets since the last call.
        Returns (DataFrame of scored flows, {protocol: number of single-packet flows})."""
        rows, singles = [], {}
        with self.lock:
            for key, flow in list(self.flows.items()):
                if flow.window_packets:
                    if flow.last > flow.first:
                        rows.append(flow.features(self.flag_mode))
                    else:
                        singles[flow.proto] = singles.get(flow.proto, 0) + 1
                    flow.window_packets = 0
                if now - flow.last > self.idle or now - flow.first > self.active:
                    del self.flows[key]
        df = pd.DataFrame(rows, columns=config.FEATURES + ["Protocol"])
        df.attrs["single_packet_flows"] = singles
        return df, singles


def add_frame(table, ts, parsed):
    """Add one captured frame to the table, cutting merged blocks into packets if
    config.RESEGMENT is on (see config.py)."""
    src, dst, sport, dport, proto, payload, flags = parsed
    seg = config.SEGMENT_PAYLOAD.get(proto) if config.RESEGMENT else None
    if not seg or payload <= config.MAX_REAL_PAYLOAD.get(proto, seg):
        table.add_packet(ts, src, dst, sport, dport, proto, payload, flags)
        return
    n = -(-payload // seg)                   # number of real packets in this block
    for i in range(n):
        size = seg if i < n - 1 else payload - seg * (n - 1)
        f = flags if i == 0 else flags & ~(SYN | FIN | RST)
        table.add_packet(ts + i * config.SEGMENT_SPACING_S, src, dst, sport, dport, proto, size, f)


class Capture(threading.Thread):
    """Reads every frame of one network interface (raw socket, needs root)."""

    def __init__(self, iface, table):
        super().__init__(daemon=True, name="capture-%s" % iface)
        self.iface, self.table = iface, table
        self.stop_event = threading.Event()
        self.sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
        self.sock.bind((iface, 0))
        self.sock.settimeout(0.5)

    def run(self):
        while not self.stop_event.is_set():
            try:
                frame = self.sock.recv(65535)
            except socket.timeout:
                continue
            except OSError:
                break                        # interface gone (lab stopped)
            parsed = parse_frame(frame)
            if parsed is not None:
                add_frame(self.table, time.time(), parsed)

    def stop(self):
        self.stop_event.set()
