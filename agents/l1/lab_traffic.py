"""Generate normal traffic or attacks inside the running Mininet lab.

Run in the lab container (docker exec), while lab.py is running with --cli.
Everything is sent from h1 to h2 over the chosen path (0 = sA, 1 = sB).

    python3 -m agents.l1.lab_traffic normal   --path 0 --duration 60   # QUIC downloads (picoquic)
    python3 -m agents.l1.lab_traffic udpflood --path 0 --duration 20   # UDP flood, one flow
    python3 -m agents.l1.lab_traffic udpflood --path 0 --random-ports  # UDP flood, new port per packet
    python3 -m agents.l1.lab_traffic synflood --path 0 --duration 20   # TCP SYN flood
    python3 -m agents.l1.lab_traffic scan     --path 0                 # nmap SYN scan of 2000 ports
    python3 -m agents.l1.lab_traffic plan     --path 1                 # demo: QUIC on both paths +
                                                                       # UDP flood on path 1 every 60 s

Rates are limited on purpose (default 2000 packets/s) so the VM does not freeze.
Note the start and end time printed: they are the ground truth of the experiment.
"""
import argparse
import os
import subprocess
import time

from common.lab_host import find_host_pid

PICOQUIC = "/opt/picoquic/picoquicdemo"
CERT, KEY = "/opt/certs/cert.pem", "/opt/certs/key.pem"
SERVER = {0: "10.0.1.2", 1: "10.0.2.2"}


def in_host(host, args, background=False):
    command = ["mnexec", "-a", str(find_host_pid(host))] + args
    if background:
        return subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return subprocess.run(command, capture_output=True, text=True)


def start_server(size_mb):
    """picoquic server on h2 (listens on both paths), serving /tmp/www/data.bin."""
    os.makedirs("/tmp/www", exist_ok=True)
    if not os.path.exists("/tmp/www/data.bin"):
        subprocess.run(["dd", "if=/dev/urandom", "of=/tmp/www/data.bin", "bs=1M",
                        "count=%d" % size_mb], check=True, capture_output=True)
    server = in_host("h2", [PICOQUIC, "-p", "4433", "-c", CERT, "-k", KEY, "-w", "/tmp/www"],
                     background=True)
    os.makedirs("/tmp/dl", exist_ok=True)
    time.sleep(1)
    return server


def download_loop(path, end, stop=None):
    n = 0
    while time.time() < end and not (stop is not None and stop.is_set()):
        in_host("h1", ["timeout", "60", PICOQUIC, "-n", "test.example.com", "-o",
                       "/tmp/dl/p%d" % path, SERVER[path], "4433", "/data.bin"])
        n += 1
        print("  path %d: download %d done" % (path, n), flush=True)


def normal(path, duration, size_mb):
    server = start_server(size_mb)
    os.makedirs("/tmp/dl/p%d" % path, exist_ok=True)
    try:
        download_loop(path, time.time() + duration)
    finally:
        server.terminate()


def plan(attack_path, cycle_s, attack_s, rate, size_mb, duration):
    """Demo plan for run_demo --l1 lab: normal QUIC downloads on BOTH paths all the time,
    and a UDP flood on attack_path for attack_s seconds in every cycle_s-second cycle
    (first attack after cycle_s - attack_s seconds). Prints the ground truth."""
    import threading
    server = start_server(size_mb)
    stop = threading.Event()
    end = time.time() + (duration or 10 ** 9)
    workers = []
    for pid in SERVER:
        os.makedirs("/tmp/dl/p%d" % pid, exist_ok=True)
        t = threading.Thread(target=download_loop, args=(pid, end, stop), daemon=True)
        t.start()
        workers.append(t)
    interval = "u%d" % max(1, int(1e6 / rate))
    try:
        while time.time() < end:
            time.sleep(max(0.0, min(cycle_s - attack_s, end - time.time())))
            if time.time() >= end:
                break
            print("TRUTH udpflood path %d START %.3f" % (attack_path, time.time()), flush=True)
            hping(attack_path, attack_s,
                  ["--udp", "-p", "4433", "-d", "1000", "-i", interval, "-k", "-s", "40000"])
            print("TRUTH udpflood path %d END %.3f" % (attack_path, time.time()), flush=True)
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        server.terminate()


def hping(path, duration, extra):
    return in_host("h1", ["timeout", str(int(duration)), "hping3"] + extra + [SERVER[path]])


def main():
    parser = argparse.ArgumentParser(description="Traffic generator for L1 tests")
    parser.add_argument("kind", choices=["normal", "udpflood", "synflood", "scan", "plan"])
    parser.add_argument("--path", type=int, default=0, choices=[0, 1])
    parser.add_argument("--duration", type=float, default=20)
    parser.add_argument("--rate", type=int, default=2000, help="packets per second (floods)")
    parser.add_argument("--random-ports", action="store_true", help="udpflood: new source port per packet")
    parser.add_argument("--size-mb", type=int, default=20, help="normal/plan: file size")
    parser.add_argument("--cycle", type=float, default=60, help="plan: cycle length in seconds")
    parser.add_argument("--attack-s", type=float, default=20, help="plan: flood length per cycle")
    args = parser.parse_args()

    interval = "u%d" % max(1, int(1e6 / args.rate))
    print("%s on path %d -> %s: START %s" % (args.kind, args.path, SERVER[args.path],
                                              time.strftime("%H:%M:%S")), flush=True)
    if args.kind == "plan":
        plan(args.path, args.cycle, args.attack_s, args.rate, args.size_mb, 0)
    elif args.kind == "normal":
        normal(args.path, args.duration, args.size_mb)
    elif args.kind == "udpflood":
        keep = [] if args.random_ports else ["-k", "-s", "40000"]
        hping(args.path, args.duration, ["--udp", "-p", "4433", "-d", "1000", "-i", interval] + keep)
    elif args.kind == "synflood":
        hping(args.path, args.duration, ["-S", "-p", "4433", "-i", interval])
    else:
        r = in_host("h1", ["nmap", "-sS", "-T4", "-Pn", "-p", "1-2000", SERVER[args.path]])
        print(r.stdout[-300:])
    print("%s END %s" % (args.kind, time.strftime("%H:%M:%S")), flush=True)


if __name__ == "__main__":
    main()
