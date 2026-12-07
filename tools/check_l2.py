"""Automatic check of the L2 agent in the running lab (run it in terminal E).

It needs the lab (A), the bus proxy (B) and the L2 agent (D) to be running.
It injects faults one after the other, listens to the bus and prints PASS / FAIL
for each expectation.  It takes about 3 to 5 minutes.  At the end (even if you
press Ctrl+C) it removes the faults it created.

    python3 -m tools.check_l2
    python3 -m tools.check_l2 --scale 2      # wait twice as long (slow machine, --period 1.0)
"""
import argparse
import sys
import time

from common import bus


class Listener:
    """Reads the bus and remembers the latest PATH_STATE of each path and all EVENTs."""

    def __init__(self, sock):
        self.sock = sock
        self.state = {}      # path_id -> payload of the latest PATH_STATE
        self.events = []     # list of (path_id, event name)

    def pump(self, wait_ms=200):
        message = bus.receive(self.sock, wait_ms)
        if message is None:
            return
        payload = message.get("payload", {})
        if message.get("msg_type") == "PATH_STATE":
            self.state[payload["path_id"]] = payload
        elif message.get("msg_type") == "EVENT":
            self.events.append((payload["path_id"], payload["event"]))

    def wait_until(self, condition, timeout_s):
        """Read the bus until condition() is true. Returns the seconds waited, or None on timeout."""
        start = time.monotonic()
        while time.monotonic() - start < timeout_s:
            self.pump()
            if condition():
                return time.monotonic() - start
        return None


class LabFaults:
    """The real faults, using tools/lab_faults.py."""

    def loss(self, path, percent):
        from tools.lab_faults import apply_loss
        apply_loss(path, percent)

    def cut(self, path):
        from tools.lab_faults import set_link
        set_link(path, up=False)

    def restore(self, path):
        from tools.lab_faults import set_link
        set_link(path, up=True)


def run_checks(sock, faults, scale=1.0, show=print):
    """Run every check. Returns a list of (name, ok, detail)."""
    listener = Listener(sock)
    results = []

    def record(name, ok, detail=""):
        results.append((name, ok, detail))
        show("  [%s] %s %s" % ("PASS" if ok else "FAIL", name, detail))

    def new_event(mark, path, name):
        return (path, name) in listener.events[mark:]

    try:
        show("0. Clean start")
        for path in (0, 1):
            faults.loss(path, 0)
            faults.restore(path)

        show("1. Normal state: both paths measured")
        seen = listener.wait_until(
            lambda: all(p in listener.state and listener.state[p]["available"]
                        and listener.state[p]["confidence"] >= 0.9
                        and listener.state[p]["loss"] is not None for p in (0, 1)),
            30 * scale)
        record("both paths available, confidence >= 0.9, loss measured", seen is not None,
               "" if seen is None else "(after %.0f s)" % seen)
        if seen is None:
            show("   Is the L2 agent (terminal D) running and the proxy (B) started first?")
            show("   Watch terminal C: if PATH_STATE lines show available=False, check D's log.")
            show("   With a slow scenario (sat-terr) start D with --period 1.0 and this script with --scale 2.")
            return results
        for path in (0, 1):
            st = listener.state[path]
            record("path %d: rtt, jitter and loss are measured" % path,
                   None not in (st["rtt"], st["jitter"], st["loss"]), "(rtt=%s ms)" % st["rtt"])
            record("path %d: bandwidth is measured" % path, st["bandwidth"] is not None,
                   "" if st["bandwidth"] is not None else
                   "-> run: ovs-vsctl get Interface sA-eth1 statistics   and check OVS_H1_PORTS in config.py")

        show("2. 5 %% loss on path 0 -> path_degraded (up to %d s)" % (90 * scale))
        mark = len(listener.events)
        faults.loss(0, 5)
        waited = listener.wait_until(lambda: new_event(mark, 0, "path_degraded"), 90 * scale)
        record("EVENT path_degraded on path 0", waited is not None,
               "" if waited is None else "(after %.0f s)" % waited)
        record("no event on path 1 meanwhile", not any(e[0] == 1 for e in listener.events[mark:]))

        show("3. Loss removed -> measured loss goes back below 1 %% (up to %d s)" % (120 * scale))
        faults.loss(0, 0)
        waited = listener.wait_until(
            lambda: listener.state[0]["loss"] is not None and listener.state[0]["loss"] < 1.0,
            120 * scale)
        record("path 0 loss < 1 %", waited is not None,
               "" if waited is None else "(after %.0f s)" % waited)

        show("4. Path 1 cut -> path_down (up to %d s)" % (15 * scale))
        mark = len(listener.events)
        faults.cut(1)
        waited = listener.wait_until(lambda: new_event(mark, 1, "path_down"), 15 * scale)
        record("EVENT path_down on path 1", waited is not None,
               "" if waited is None else "(after %.1f s)" % waited)
        listener.wait_until(lambda: not listener.state[1]["available"], 5 * scale)
        record("path 1 PATH_STATE: available=false and confidence=0",
               not listener.state[1]["available"] and listener.state[1]["confidence"] == 0.0)
        record("path 0 still available", listener.state[0]["available"])
        record("path_down sent only once",
               [e for e in listener.events[mark:] if e == (1, "path_down")] == [(1, "path_down")])

        show("5. Path 1 restored -> available again, low confidence")
        mark = len(listener.events)
        faults.restore(1)
        waited = listener.wait_until(lambda: listener.state[1]["available"], 30 * scale)
        record("path 1 available again", waited is not None,
               "" if waited is None else "(after %.1f s)" % waited)
        if waited is not None:
            record("confidence restarts low (< 0.5)", listener.state[1]["confidence"] < 0.5,
                   "(confidence=%s)" % listener.state[1]["confidence"])

        show("6. Quiet period (%d s): no false path_degraded after the recovery" % (40 * scale))
        listener.wait_until(lambda: new_event(mark, 1, "path_degraded"), 40 * scale)
        record("no path_degraded on path 1 after the recovery", not new_event(mark, 1, "path_degraded"))
    finally:
        show("Cleaning: removing the faults")
        for path in (0, 1):
            faults.loss(path, 0)
            faults.restore(path)
    return results


def main():
    parser = argparse.ArgumentParser(description="Automatic check of the L2 agent in the lab")
    parser.add_argument("--sub", default=bus.SUBSCRIBE_ENDPOINT)
    parser.add_argument("--scale", type=float, default=1.0, help="multiply all waiting times")
    args = parser.parse_args()

    sock = bus.make_subscriber(["PATH_STATE", "EVENT"], args.sub)
    time.sleep(0.5)
    try:
        results = run_checks(sock, LabFaults(), args.scale)
    except KeyboardInterrupt:
        print("interrupted")
        return 1
    except RuntimeError as error:
        sys.exit("error: %s" % error)
    failed = [r for r in results if not r[1]]
    print("\n%d checks, %d passed, %d failed" % (len(results), len(results) - len(failed), len(failed)))
    return 1 if failed or not results else 0


if __name__ == "__main__":
    sys.exit(main())
