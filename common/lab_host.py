"""Run commands inside a Mininet host (h1, h2) from another process.

Mininet hosts are shells living in their own network namespace.  They are
started as:   bash --norc --noediting -is mininet:h1
So we find the PID of that shell with pgrep, then use `mnexec -a PID cmd...`
(a tool installed with Mininet) to run `cmd` inside the same namespace.

This lets the L2 agent run as a separate process (as the report wants)
instead of living inside lab.py.  It needs root: the lab container is
started with --privileged and runs as root, so this is fine there.
"""
import os
import subprocess

_pid_cache = {}


def find_host_pid(host):
    """PID of the Mininet shell of `host` (for example "h1")."""
    # If the lab was restarted, the old shell no longer exists: look for the new one.
    if host in _pid_cache and not os.path.exists("/proc/%d" % _pid_cache[host]):
        del _pid_cache[host]
    if host not in _pid_cache:
        result = subprocess.run(["pgrep", "-f", "mininet:%s$" % host],
                                capture_output=True, text=True)
        pids = result.stdout.split()
        if not pids:
            raise RuntimeError(
                "Mininet host %r not found. Is lab.py running in THIS container?" % host)
        _pid_cache[host] = int(pids[0])
    return _pid_cache[host]


def run_in_host(host, args, timeout=None):
    """Run the command `args` (a list) inside `host`.

    Returns (returncode, output). If the command takes longer than `timeout`
    seconds it is killed and (None, "") is returned.
    """
    command = ["mnexec", "-a", str(find_host_pid(host))] + list(args)
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return None, ""
    return result.returncode, result.stdout + result.stderr


def run_local(args, timeout=None):
    """Run a command in the container itself (where Open vSwitch lives)."""
    try:
        result = subprocess.run(list(args), capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return None, ""
    return result.returncode, result.stdout + result.stderr
