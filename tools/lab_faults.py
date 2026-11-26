"""Create and remove faults on a path of the running Mininet lab, to test L2.

Run it in the lab container (a second terminal), from the repository root:

    python3 -m tools.lab_faults show                 # delay / loss of both paths now
    python3 -m tools.lab_faults loss 0 5             # 5 % packet loss on path 0
    python3 -m tools.lab_faults loss 0 0             # remove the loss
    python3 -m tools.lab_faults cut 1                # cut path 1 (interface down)
    python3 -m tools.lab_faults restore 1            # bring path 1 back

"loss" changes the netem qdisc that Mininet created on BOTH ends of the link
(h1-ethN inside h1, and sA-eth1 / sB-eth1 in the container), exactly like the
--loss0 option of lab.py does.  The existing delay is kept.
"""
import argparse
import re
import sys

from agents.l2 import config
from common.lab_host import run_in_host, run_local


def show_qdisc(where, interface):
    """Print the qdisc lines of an interface and return the netem line (or None)."""
    if where == "h1":
        _code, output = run_in_host("h1", ["tc", "qdisc", "show", "dev", interface], timeout=3)
    else:
        _code, output = run_local(["tc", "qdisc", "show", "dev", interface], timeout=3)
    return next((line for line in output.splitlines() if "netem" in line), None)


def set_loss(where, interface, percent):
    line = show_qdisc(where, interface)
    if line is None:
        print("  %s: no netem qdisc found (is the lab running?)" % interface)
        return False
    # example line:  qdisc netem 10: parent 5:1 limit 1000 delay 5ms loss 1%
    parent = re.search(r"parent (\S+)", line).group(1)
    handle = re.search(r"netem (\S+):", line).group(1) + ":"
    command = ["tc", "qdisc", "change", "dev", interface, "parent", parent, "handle", handle, "netem"]
    delay = re.search(r"delay (\S+)", line)
    if delay:
        command += ["delay", delay.group(1)]
    command += ["loss", "%s%%" % percent]
    if where == "h1":
        code, output = run_in_host("h1", command, timeout=3)
    else:
        code, output = run_local(command, timeout=3)
    print("  %s: %s" % (interface, "ok" if code == 0 else "FAILED: " + output.strip()))
    return code == 0


def apply_loss(path_id, percent):
    """Set `percent` % loss on both ends of the link of a path. True if it worked."""
    ok1 = set_loss("h1", config.H1_INTERFACES[path_id], percent)
    ok2 = set_loss("local", config.OVS_H1_PORTS[path_id], percent)
    return ok1 and ok2


def set_link(path_id, up):
    """Bring the interface of h1 for this path up (True) or down (False)."""
    interface = config.H1_INTERFACES[path_id]
    state = "up" if up else "down"
    code, output = run_in_host("h1", ["ip", "link", "set", "dev", interface, state], timeout=3)
    print("%s %s: %s" % (interface, state, "ok" if code == 0 else "FAILED: " + output.strip()))
    return code == 0


def main():
    parser = argparse.ArgumentParser(description="Inject faults in the Mininet lab")
    parser.add_argument("action", choices=["show", "loss", "cut", "restore"])
    parser.add_argument("path", nargs="?", type=int, choices=config.PATH_IDS)
    parser.add_argument("percent", nargs="?", type=float, help="loss in %% (for 'loss')")
    args = parser.parse_args()

    if args.action == "show":
        for pid in config.PATH_IDS:
            print("path %d  %s: %s" % (pid, config.H1_INTERFACES[pid],
                                      show_qdisc("h1", config.H1_INTERFACES[pid])))
            print("        %s: %s" % (config.OVS_H1_PORTS[pid],
                                      show_qdisc("local", config.OVS_H1_PORTS[pid])))
        return 0

    if args.path is None:
        parser.error("this action needs a path number (0 or 1)")
    if args.action == "loss":
        if args.percent is None:
            parser.error("'loss' needs a percentage, e.g.  loss 0 5")
        return 0 if apply_loss(args.path, args.percent) else 1

    return 0 if set_link(args.path, up=(args.action == "restore")) else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except RuntimeError as error:           # e.g. the Mininet lab is not running
        sys.exit("error: %s" % error)
