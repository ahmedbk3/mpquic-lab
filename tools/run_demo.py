"""Single-command launcher for the MPQUIC multi-agent system.

Starts Mininet + OS-Ken (optional), ZeroMQ bus proxy, live web dashboard,
L2, L4, L5, L3, L6, R1 and its relay, the journal, and L1 (real or scripted fake L1) in one terminal, and
shuts everything down cleanly on Ctrl+C or after --duration seconds.

L1 modes (--l1):
    auto     real L1 with the first data found: replay (--data merged.csv), else
             dataset (--flows, lab recording), else the scripted fake (with a warning)
    replay   real L1 (trained model) on the test flows of merged.csv
    dataset  real L1 on flows recorded in the Mininet lab (build_dataset.py flows.csv)
    lab      real L1 on a live capture of sA-eth2 / sB-eth2 (needs Mininet);
             add --traffic to generate QUIC on both paths + a periodic UDP flood
    fake     scripted RISK values (tools/fake_inputs.py), no model needed
The real L1 needs the mpquic-lab:l1 image (Dockerfile.l1: scikit-learn 1.7.2, pandas).
If it cannot start or dies, run_demo falls back to the fake L1 (unless --no-l1-fallback);
the dashboard always shows which L1 is running.

Examples:
    # Full Mininet lab + OVS + all agents + real L1 + web UI on http://localhost:8080
    python3 -m tools.run_demo --scenario dual-fiber

    # Real L1 on a live capture, with generated traffic and attacks
    python3 -m tools.run_demo --scenario dual-fiber --l1 lab --traffic

    # Without Mininet (simulated L2 + FakeBackend L6, no --privileged needed)
    python3 -m tools.run_demo --no-mininet --l1 dataset --speed 2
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


MODEL_PATH = os.path.join("agents", "l1", "model", "l1_model.joblib")


def _real_l1_problem(py: str) -> str:
    """Why the real L1 cannot run in this container ('' if it can)."""
    if not os.path.exists(MODEL_PATH):
        return "no trained model at %s (python3 -m agents.l1.train)" % MODEL_PATH
    check = subprocess.run([py, "-c", "import sklearn, pandas, joblib"], capture_output=True)
    if check.returncode != 0:
        return ("scikit-learn/pandas missing: use the mpquic-lab:l1 image "
                "(docker build -f Dockerfile.l1 -t mpquic-lab:l1 .)")
    return ""


def resolve_l1_mode(args, py: str) -> str:
    """Pick the L1 mode to run; prints why when it is not the one asked for."""
    mode = args.l1
    if mode == "fake":
        return mode
    problem = _real_l1_problem(py)
    if problem:
        if args.no_l1_fallback:
            sys.exit("error: real L1 unavailable: %s" % problem)
        print("[L1] WARNING real L1 unavailable: %s -> using the scripted fake L1" % problem,
              flush=True)
        return "fake"
    if mode == "auto":
        if os.path.exists(args.data):
            mode = "replay"
        elif os.path.exists(args.flows):
            mode = "dataset"
        else:
            print("[L1] WARNING no data for the real L1 (%s, %s) -> scripted fake L1. "
                  "Mount merged.csv on /data or use --l1 lab." % (args.data, args.flows), flush=True)
            return "fake"
    if mode == "replay" and not os.path.exists(args.data):
        sys.exit("error: --l1 replay needs merged.csv (--data %s not found)" % args.data)
    if mode == "dataset" and not os.path.exists(args.flows):
        sys.exit("error: --l1 dataset needs a lab flows.csv (--flows %s not found)" % args.flows)
    if mode == "lab" and args.no_mininet:
        sys.exit("error: --l1 lab captures the Mininet switch ports: remove --no-mininet")
    return mode


def l1_command(py: str, mode: str, args) -> List[str]:
    cmd = [py, "-m", "agents.l1.l1_agent", "--source", mode]
    if mode == "replay":
        cmd += ["--data", args.data, "--attacked-path", str(args.attacked_path)]
    elif mode == "dataset":
        cmd += ["--flows", args.flows, "--speed", str(args.speed)]
    return cmd


def _tail(path: str, n: int = 8) -> str:
    try:
        with open(path, errors="replace") as f:
            return "".join(f.readlines()[-n:])
    except OSError:
        return ""


def main():
    parser = argparse.ArgumentParser(description="One-command launcher for the MPQUIC agents")
    parser.add_argument("--scenario", default="dual-fiber",
                        choices=["dual-fiber", "eth-wifi", "sat-terr", "cellular", "adsl"])
    parser.add_argument("--no-mininet", action="store_true",
                        help="run with L2 --source sim and L6 --backend fake (no Mininet)")
    parser.add_argument("--l1", choices=["auto", "replay", "dataset", "lab", "fake"], default="auto",
                        help="which L1 to run (see the module docstring); default auto = real L1")
    parser.add_argument("--data", default="/data/merged.csv",
                        help="merged.csv path for --l1 replay")
    parser.add_argument("--flows", default="results/dataset/merged_dual-fiber/flows.csv",
                        help="lab flows.csv for --l1 dataset")
    parser.add_argument("--speed", type=float, default=1.0, help="--l1 dataset: replay speed")
    parser.add_argument("--attacked-path", type=int, default=1, choices=[0, 1],
                        help="--l1 replay / --traffic: path that gets the attack")
    parser.add_argument("--traffic", action="store_true",
                        help="--l1 lab: QUIC downloads on both paths + UDP flood every 60 s")
    parser.add_argument("--no-l1-fallback", action="store_true",
                        help="stop instead of falling back to the fake L1")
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

        # 5. L1 (real agent with the trained model, or scripted fake as a fallback)
        def start_fake_l1():
            return subprocess.Popen(
                [py, "-m", "tools.fake_inputs", "--mode", "l1",
                 "--low-s", "2.5", "--high-s", "3.5", "--recover-s", "3.0"],
                stdout=open("/tmp/mpquic-logs/fake_l1.log", "a"),
                stderr=subprocess.STDOUT,
            )

        l1_mode = resolve_l1_mode(args, py)
        l1_proc = fake_proc = None
        loop_fake = args.loop_fake_l1
        if l1_mode == "fake":
            fake_proc = start_fake_l1()
            procs.append(fake_proc)
            print("[start] fake_l1      pid=%d  (scripted RISK: low -> high -> low)" % fake_proc.pid,
                  flush=True)
        else:
            l1_proc = spawn("l1", l1_command(py, l1_mode, args))
            print("[L1] real agent, source=%s (model %s)" % (l1_mode, MODEL_PATH), flush=True)
            if l1_mode == "lab" and args.traffic:
                spawn("traffic", [py, "-m", "agents.l1.lab_traffic", "plan",
                                  "--path", str(args.attacked_path)])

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
            if l1_proc is not None and l1_proc.poll() is not None:
                print("\n[L1] real agent exited (code %s). Last lines of /tmp/mpquic-logs/l1.log:\n%s"
                      % (l1_proc.returncode, _tail("/tmp/mpquic-logs/l1.log")), flush=True)
                l1_proc = None
                if args.no_l1_fallback:
                    break
                print("[L1] falling back to the scripted fake L1 (dashboard shows SCRIPTED)",
                      flush=True)
                fake_proc = start_fake_l1()
                procs.append(fake_proc)
                loop_fake = True
            if fake_proc is not None and loop_fake and fake_proc.poll() is not None:
                fake_proc = start_fake_l1()
                procs.append(fake_proc)
            time.sleep(0.3)
    finally:
        print("\nstopping all processes...", flush=True)
        _stop_all(procs)


if __name__ == "__main__":
    main()
