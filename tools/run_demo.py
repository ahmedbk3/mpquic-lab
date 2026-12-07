"""Single-command launcher for the MPQUIC multi-agent system.

Starts Mininet + OS-Ken (optional), ZeroMQ bus proxy, live web dashboard,
L2, L4, L5, L3, L6, R1 and its relay, the journal, and L1 (real or scripted fake L1) in one terminal, and
shuts everything down cleanly on Ctrl+C or after --duration seconds.

Examples:
    # Full Mininet lab + OVS + all agents + web UI on http://localhost:8080
    python3 -m tools.run_demo --scenario dual-fiber

    # Without Mininet (simulated L2 + FakeBackend L6, no --privileged needed)
    python3 -m tools.run_demo --no-mininet --duration 15
"""
import argparse
import os
import signal
import subprocess
import sys
import time
from typing import List


def _wait_for_switches(timeout_s: float = 20.0) -> bool:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        r_a = subprocess.run(["ovs-vsctl", "br-exists", "sA"], capture_output=True)
        r_b = subprocess.run(["ovs-vsctl", "br-exists", "sB"], capture_output=True)
        if r_a.returncode == 0 and r_b.returncode == 0:
            return True
        time.sleep(0.5)
    return False


def _stop_all(procs: List[subprocess.Popen]) -> None:
    for p in reversed(procs):
        if p.poll() is None:
            try:
                p.terminate()
            except OSError:
                pass
    deadline = time.monotonic() + 3.0
    for p in reversed(procs):
        if p.poll() is None:
            wait = max(0.1, deadline - time.monotonic())
            try:
                p.wait(timeout=wait)
            except subprocess.TimeoutExpired:
                p.kill()


def main():
    parser = argparse.ArgumentParser(description="One-command launcher for the MPQUIC agents")
    parser.add_argument("--scenario", default="dual-fiber",
                        choices=["dual-fiber", "eth-wifi", "sat-terr", "cellular", "adsl"])
    parser.add_argument("--no-mininet", action="store_true",
                        help="run with L2 --source sim and L6 --backend fake (no Mininet)")
    parser.add_argument("--l1", choices=["fake", "replay", "lab"], default="fake",
                        help="fake: scripted RISK; replay/lab: real L1 agent")
    parser.add_argument("--data", default="/data/merged.csv",
                        help="merged.csv path when --l1 replay")
    parser.add_argument("--port", type=int, default=8080, help="web dashboard port (0 disables)")
    parser.add_argument("--step", type=float, default=0.25, help="L3 decision step in seconds")
    parser.add_argument("--duration", type=float, default=0,
                        help="stop automatically after N seconds (0 = until Ctrl+C)")
    parser.add_argument("--loop-fake-l1", action="store_true",
                        help="repeat fake L1 attack/recovery cycle until stopped")
    parser.add_argument("--no-r1", action="store_true",
                        help="'local only' variant: no relay and no R1")
    parser.add_argument("--r1-mode", choices=["event", "systematic"], default="event",
                        help="call R1 on events, or at every decision step")
    parser.add_argument("--r1-delay-ms", type=int, default=0, help="simulate a slow R1")
    parser.add_argument("--stop-r1-at", type=float, default=0,
                        help="stop R1 after N seconds (to see the degraded mode)")
    parser.add_argument("--restart-r1-at", type=float, default=0,
                        help="start R1 again after N seconds (to see the recovery)")
    args = parser.parse_args()

    procs: List[subprocess.Popen] = []
    stop = {"now": False}

    def handle_sig(_signum, _frame):
        stop["now"] = True

    signal.signal(signal.SIGINT, handle_sig)
    signal.signal(signal.SIGTERM, handle_sig)

    os.makedirs("/tmp/mpquic-logs", exist_ok=True)
    for old in ("bus.jsonl", "cost_r1.csv", "cost_relay.csv"):     # one run, one journal
        if os.path.exists("/tmp/mpquic-logs/" + old):
            os.remove("/tmp/mpquic-logs/" + old)
    py = sys.executable

    def spawn(name: str, cmd: List[str], stdin=None) -> subprocess.Popen:
        log_f = open("/tmp/mpquic-logs/%s.log" % name, "w")
        proc = subprocess.Popen(cmd, stdin=stdin, stdout=log_f, stderr=subprocess.STDOUT)
        procs.append(proc)
        print("[start] %-12s pid=%d  (log: /tmp/mpquic-logs/%s.log)" % (name, proc.pid, name),
              flush=True)
        return proc

    try:
        # 1. Mininet lab (optional)
        if not args.no_mininet:
            lab_proc = subprocess.Popen(
                [py, "lab.py", "--scenario", args.scenario, "--cli"],
                stdin=subprocess.PIPE,
                stdout=open("/tmp/mpquic-logs/lab.log", "w"),
                stderr=subprocess.STDOUT,
            )
            procs.append(lab_proc)
            print("[start] lab.py       pid=%d  waiting for switches sA, sB..." % lab_proc.pid,
                  flush=True)
            if not _wait_for_switches():
                sys.exit("error: Mininet switches sA/sB did not come up (see /tmp/mpquic-logs/lab.log)")
            time.sleep(1.5)

        # 2. ZeroMQ bus proxy
        spawn("bus_proxy", [py, "-m", "tools.bus_proxy"])
        time.sleep(0.4)

        # 3. Web dashboard (optional)
        if args.port > 0:
            spawn("dashboard", [py, "-m", "tools.dashboard", "--port", str(args.port)])
            print("==> Live topology dashboard: http://localhost:%d" % args.port, flush=True)

        # journal of every message (report 5.2)
        spawn("journal", [py, "-m", "tools.bus_monitor", "--quiet",
                          "--log", "/tmp/mpquic-logs/bus.jsonl"])

        # 4. Agents: L2, L4, L5, L3, L6
        l2_source = "sim" if args.no_mininet else "lab"
        l6_backend = "fake" if args.no_mininet else "ovs"
        spawn("l2", [py, "-m", "agents.l2.l2_agent", "--source", l2_source])
        spawn("l4", [py, "-m", "agents.l4.l4_agent", "--scenario", args.scenario, "--republish", "2.0"])
        spawn("l5", [py, "-m", "agents.l5.l5_agent", "--scenario", args.scenario])
        spawn("l3", [py, "-m", "agents.l3.l3_agent", "--scenario", args.scenario, "--step", str(args.step)])
        spawn("l6", [py, "-m", "agents.l6.l6_agent", "--backend", l6_backend])
        r1_cmd = [py, "-m", "agents.r1.r1_agent", "--delay-ms", str(args.r1_delay_ms),
                  "--cost-log", "/tmp/mpquic-logs/cost_r1.csv"]
        r1_proc = None
        if not args.no_r1:
            r1_proc = spawn("r1", r1_cmd)
            spawn("relay", [py, "-m", "agents.r1.relay", "--mode", args.r1_mode,
                            "--cost-log", "/tmp/mpquic-logs/cost_relay.csv"])
        time.sleep(0.8)

        # 5. L1 (real or fake scripted)
        if args.l1 == "replay":
            spawn("l1", [py, "-m", "agents.l1.l1_agent", "--source", "replay", "--data", args.data])
        elif args.l1 == "lab":
            spawn("l1", [py, "-m", "agents.l1.l1_agent", "--source", "lab"])
        else:
            def start_fake_l1():
                return subprocess.Popen(
                    [py, "-m", "tools.fake_inputs", "--mode", "l1",
                     "--low-s", "2.5", "--high-s", "3.5", "--recover-s", "3.0"],
                    stdout=open("/tmp/mpquic-logs/fake_l1.log", "w"),
                    stderr=subprocess.STDOUT,
                )
            fake_proc = start_fake_l1()
            procs.append(fake_proc)
            print("[start] fake_l1      pid=%d  (scripted RISK: low -> high -> low)" % fake_proc.pid,
                  flush=True)

        # 6. Stream bus monitor summary in this foreground terminal
        mon_proc = subprocess.Popen(
            [py, "-m", "tools.bus_monitor", "--validate",
             "--topics", "ADMISSIBLE_PATHS", "RISK", "PROPOSAL", "VERDICT", "EXEC_REPORT", "EVENT",
             "PARAMS_UPDATE"]
        )
        procs.append(mon_proc)

        started = time.monotonic()
        r1_stopped = r1_restarted = False
        while not stop["now"]:
            elapsed = time.monotonic() - started
            if r1_proc and args.stop_r1_at and not r1_stopped and elapsed >= args.stop_r1_at:
                print("[demo] stopping R1", flush=True)
                r1_proc.terminate()
                r1_stopped = True
            if r1_stopped and args.restart_r1_at and not r1_restarted \
                    and elapsed >= args.restart_r1_at:
                print("[demo] starting R1 again", flush=True)
                r1_proc = spawn("r1_restarted", r1_cmd)
                r1_restarted = True
            if args.duration and (time.monotonic() - started) >= args.duration:
                break
            if args.l1 == "fake" and args.loop_fake_l1 and fake_proc.poll() is not None:
                fake_proc = start_fake_l1()
                procs.append(fake_proc)
            time.sleep(0.3)
    finally:
        print("\nstopping all processes...", flush=True)
        _stop_all(procs)


if __name__ == "__main__":
    main()
