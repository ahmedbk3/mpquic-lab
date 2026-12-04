"""Tests of the live flow extractor. No Mininet needed.

    python3 -m unittest agents.l1.tests.test_flows -v
"""
import os
import socket
import struct
import threading
import time
import unittest

from agents.l1 import config
from agents.l1.flows import ACK, RST, SYN, Capture, FlowTable, add_frame, parse_frame
from agents.l1.l1_agent import L1Agent

ETH = b"\x00" * 12 + b"\x08\x00"


def ip_header(src, dst, proto, payload_len, l4_len):
    total = 20 + l4_len + payload_len
    return struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 0, 0, 64, proto, 0,
                       socket.inet_aton(src), socket.inet_aton(dst))


def udp_frame(src, dst, sport, dport, payload):
    return ETH + ip_header(src, dst, 17, payload, 8) + \
        struct.pack("!HHHH", sport, dport, 8 + payload, 0) + b"x" * payload


def tcp_frame(src, dst, sport, dport, flags, payload=0):
    tcp = struct.pack("!HHIIBBHHH", sport, dport, 0, 0, 5 << 4, flags, 1024, 0, 0)
    return ETH + ip_header(src, dst, 6, payload, 20) + tcp + b"y" * payload


class TestParse(unittest.TestCase):
    def test_udp(self):
        self.assertEqual(parse_frame(udp_frame("10.0.1.1", "10.0.1.2", 40000, 4433, 1200)),
                         ("10.0.1.1", "10.0.1.2", 40000, 4433, 17, 1200, 0))

    def test_tcp(self):
        r = parse_frame(tcp_frame("10.0.1.1", "10.0.1.2", 5555, 80, SYN | ACK, 10))
        self.assertEqual(r[4:], (6, 10, SYN | ACK))

    def test_other_protocols_ignored(self):
        self.assertIsNone(parse_frame(b"\x00" * 12 + b"\x86\xdd" + b"\x00" * 60))   # IPv6
        icmp = ETH + ip_header("10.0.1.1", "10.0.1.2", 1, 0, 8) + b"\x00" * 8
        self.assertIsNone(parse_frame(icmp))


class TestFlowTable(unittest.TestCase):
    def test_two_way_flow_features(self):
        t = FlowTable(flag_mode="binary")
        t.add_packet(10.0, "10.0.1.1", "10.0.1.2", 40000, 4433, 17, 1000, 0)   # forward
        t.add_packet(10.1, "10.0.1.2", "10.0.1.1", 4433, 40000, 17, 200, 0)    # backward
        t.add_packet(10.3, "10.0.1.1", "10.0.1.2", 40000, 4433, 17, 1000, 0)   # forward
        df, singles = t.window(10.3)
        self.assertEqual(len(df), 1)
        self.assertEqual(singles, {})
        f = df.iloc[0]
        self.assertAlmostEqual(f["Flow Duration"], 300000, places=0)          # 0.3 s in µs
        self.assertEqual(f["Total Fwd Packets"], 2)
        self.assertEqual(f["Total Backward Packets"], 1)
        self.assertEqual(f["Total Length of Fwd Packets"], 2000)
        self.assertEqual(f["Total Length of Bwd Packets"], 200)
        self.assertAlmostEqual(f["Flow Packets/s"], 10.0)
        self.assertAlmostEqual(f["Flow Bytes/s"], 2200 / 0.3)
        self.assertEqual(f["Down/Up Ratio"], 0)
        self.assertEqual(f["Max Packet Length"], 1000)
        self.assertAlmostEqual(f["Packet Length Mean"], 2200 / 3)
        self.assertAlmostEqual(f["Fwd IAT Mean"], 300000, places=0)
        self.assertAlmostEqual(f["Flow IAT Max"], 200000, places=0)
        self.assertEqual(f["Protocol"], 17)

    def test_flags_binary_and_count(self):
        for mode, expected in (("binary", 1), ("count", 2)):
            t = FlowTable(flag_mode=mode)
            t.add_packet(1.0, "a", "b", 1, 80, 6, 0, SYN)
            t.add_packet(1.1, "b", "a", 80, 1, 6, 0, RST | ACK)
            t.add_packet(1.2, "a", "b", 1, 80, 6, 0, SYN)
            f = t.window(1.2)[0].iloc[0]
            self.assertEqual(f["SYN Flag Count"], expected)
            self.assertEqual(f["RST Flag Count"], 1)

    def test_single_packet_flows_counted_not_scored(self):
        t = FlowTable()
        for port in range(50):                        # random source ports: 50 one-packet flows
            t.add_packet(1.0, "10.0.1.1", "10.0.1.2", 30000 + port, 4433, 17, 1000, 0)
        df, singles = t.window(1.0)
        self.assertEqual(len(df), 0)
        self.assertEqual(singles, {17: 50})

    def test_window_only_reports_active_flows(self):
        t = FlowTable()
        t.add_packet(1.0, "a", "b", 1, 2, 17, 10, 0)
        t.add_packet(1.1, "a", "b", 1, 2, 17, 10, 0)
        self.assertEqual(len(t.window(1.2)[0]), 1)
        self.assertEqual(len(t.window(1.7)[0]), 0)     # no packet since the last window

    def test_idle_flow_expires_and_restarts(self):
        t = FlowTable(idle_timeout=5)
        t.add_packet(1.0, "a", "b", 1, 2, 17, 10, 0)
        t.add_packet(1.1, "a", "b", 1, 2, 17, 10, 0)
        t.window(1.2)
        t.add_packet(20.0, "a", "b", 1, 2, 17, 10, 0)  # 19 s later: a new flow
        t.add_packet(20.5, "a", "b", 1, 2, 17, 10, 0)
        f = t.window(20.5)[0].iloc[0]
        self.assertEqual(f["Total Fwd Packets"], 2)
        self.assertAlmostEqual(f["Flow Duration"], 500000, places=0)

    def test_no_inf_or_nan(self):
        t = FlowTable()
        t.add_packet(1.0, "a", "b", 1, 2, 6, 0, SYN)
        t.add_packet(1.0001, "b", "a", 2, 1, 6, 0, RST)
        df = t.window(1.1)[0]
        self.assertTrue(df.notna().all().all())
        self.assertTrue((df.abs() < float("inf")).all().all())


class TestResegment(unittest.TestCase):
    def test_big_udp_block_is_cut(self):
        t = FlowTable()
        add_frame(t, 1.0, ("10.0.1.2", "10.0.1.1", 4433, 5000, 17, 3000, 0))   # one 3000-byte block
        add_frame(t, 1.1, ("10.0.1.2", "10.0.1.1", 4433, 5000, 17, 800, 0))    # a normal packet
        f = t.window(1.1)[0].iloc[0]
        self.assertEqual(f["Total Fwd Packets"], 4)            # 1252 + 1252 + 496, then 800
        self.assertEqual(f["Max Packet Length"], 1252)
        self.assertEqual(f["Total Length of Fwd Packets"], 3800)

    def test_real_packets_are_never_cut(self):
        t = FlowTable()
        add_frame(t, 1.0, ("10.0.1.2", "10.0.1.1", 4433, 5000, 17, 1440, 0))   # real QUIC packet
        add_frame(t, 1.1, ("10.0.1.2", "10.0.1.1", 4433, 5000, 17, 1252, 0))
        f = t.window(1.1)[0].iloc[0]
        self.assertEqual(f["Total Fwd Packets"], 2)
        self.assertEqual(f["Max Packet Length"], 1440)

    def test_flags_only_on_first_piece(self):
        t = FlowTable(flag_mode="count")
        add_frame(t, 1.0, ("a", "b", 1, 80, 6, 4000, SYN | ACK))
        f = t.window(1.0)[0].iloc[0]
        self.assertEqual(f["SYN Flag Count"], 1)
        self.assertEqual(f["ACK Flag Count"], 3)

    def test_time_never_goes_back(self):
        t = FlowTable()
        add_frame(t, 1.0, ("a", "b", 1, 2, 17, 12520, 0))      # 10 pieces spread over 0.9 ms
        add_frame(t, 1.0002, ("a", "b", 1, 2, 17, 100, 0))     # arrives "inside" that spread
        df = t.window(1.1)[0]
        self.assertTrue((df[["Flow IAT Mean", "Flow IAT Max", "Flow Duration"]] >= 0).all().all())


class FakeModel:
    def score(self, flows):
        import numpy as np
        return np.zeros(len(flows))


class OneWindowSource:
    """Returns windows built by a FlowTable, like LabSource does."""
    def __init__(self, n_single):
        self.n_single = n_single

    def read_all(self, path_ids, elapsed_s, period_s):
        out = {}
        for pid in path_ids:
            t = FlowTable()
            t.add_packet(1.0, "10.0.1.1", "10.0.1.2", 5000, 4433, 17, 1000, 0)   # one normal flow
            t.add_packet(1.1, "10.0.1.2", "10.0.1.1", 4433, 5000, 17, 1000, 0)
            if pid == 1:
                for port in range(self.n_single):
                    t.add_packet(1.0, "10.0.1.1", "10.0.1.2", 30000 + port, 4433, 17, 1000, 0)
            out[pid] = t.window(1.2)[0]
        return out


class TestAgentWithLiveWindows(unittest.TestCase):
    def test_burst_of_single_flows_raises_risk(self):
        s = config.Settings()
        burst = int(s.burst_rate * s.period_s)           # flows per window that mean p_attack = 1
        agent = L1Agent(OneWindowSource(burst), FakeModel(), s)
        msgs = []
        for i in range(10):
            msgs += agent.tick(500 * (i + 1), 0.5 * (i + 1))
        last = {m["payload"]["path_id"]: m["payload"] for m in msgs if m["msg_type"] == "RISK"}
        self.assertEqual(last[1]["p_attack"], 1.0)
        self.assertEqual(last[1]["attack_family"], "flood_udp")
        self.assertEqual(last[1]["decision"], "remove")
        self.assertEqual(last[1]["single_flows"], burst)
        self.assertEqual(last[0]["decision"], "normal")

    def test_few_single_flows_stay_normal(self):
        agent = L1Agent(OneWindowSource(3), FakeModel())
        msgs = []
        for i in range(10):
            msgs += agent.tick(500 * (i + 1), 0.5 * (i + 1))
        last = [m for m in msgs if m["msg_type"] == "RISK" and m["payload"]["path_id"] == 1][-1]
        self.assertEqual(last["payload"]["decision"], "normal")


@unittest.skipUnless(os.geteuid() == 0, "raw capture needs root")
class TestCaptureLoopback(unittest.TestCase):
    def test_capture_udp_on_loopback(self):
        t = FlowTable()
        cap = Capture("lo", t)
        cap.start()
        time.sleep(0.2)
        rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        rx.bind(("127.0.0.1", 0))
        port = rx.getsockname()[1]
        tx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        for _ in range(20):
            tx.sendto(b"z" * 500, ("127.0.0.1", port))
            time.sleep(0.01)
        time.sleep(0.3)
        cap.stop()
        tx.close()
        rx.close()
        df, _ = t.window(time.time())
        mine = df[(df["Max Packet Length"] == 500)]
        self.assertGreaterEqual(len(mine), 1)
        self.assertGreaterEqual(mine["Total Fwd Packets"].max(), 20)


if __name__ == "__main__":
    unittest.main()
