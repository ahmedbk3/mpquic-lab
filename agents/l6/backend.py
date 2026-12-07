"""OpenFlow switch backends for L6: FakeBackend (tests) and OvsBackend (ovs-ofctl).

All OpenFlow 1.3 updates follow make-before-break (add new rules, then delete
old cookies, then barrier/confirm), with automatic rollback on any failure.
"""
import logging
import re
import subprocess
from abc import ABC, abstractmethod
from typing import Dict, List, Optional, Sequence, Set, Tuple

from agents.l6.planner import FlowRule, InstallPlan

log = logging.getLogger("L6.backend")


class BackendError(RuntimeError):
    """Raised when a switch is unreachable, refuses flows, or is full."""


class SwitchBackend(ABC):
    """Abstract switch execution backend."""

    @abstractmethod
    def add_flows(self, switch: str, rules: Sequence[FlowRule], cookie: int) -> None:
        """Install `rules` tagged with `cookie` on `switch`."""

    @abstractmethod
    def delete_flows(self, switch: str, cookie: int) -> None:
        """Delete all flows matching `cookie` on `switch`."""

    @abstractmethod
    def barrier(self, switch: str) -> None:
        """Confirm all prior OpenFlow modifications completed on `switch`."""

    @abstractmethod
    def dump_flows(self, switch: str) -> List[str]:
        """Return current OpenFlow rules on `switch` as human-readable lines."""


def execute_plan(backend: SwitchBackend, plan: InstallPlan) -> Tuple[bool, Optional[str]]:
    """Execute an InstallPlan atomically across switches with rollback on error.

    Order:
      1. Install all new rules on changed switches (make-before-break).
      2. Delete old cookies on changed switches.
      3. Confirm with barrier on every changed switch.
      On any BackendError: roll back deleted old rules and remove new cookies.
    """
    added: List[Tuple[str, int]] = []
    deleted: List[Tuple[str, Tuple[FlowRule, ...], int]] = []
    touched: List[str] = [sp.switch for sp in plan.switch_plans]

    try:
        # 1. Install new rules first (make-before-break).
        for sp in plan.switch_plans:
            if sp.to_add and sp.new_cookie is not None:
                backend.add_flows(sp.switch, sp.to_add, sp.new_cookie)
                added.append((sp.switch, sp.new_cookie))

        # 2. Delete old rules by cookie.
        for sp in plan.switch_plans:
            for old_c in sp.old_cookies:
                backend.delete_flows(sp.switch, old_c)
                deleted.append((sp.switch, sp.old_rules_for_rollback, old_c))

        # 3. Confirm on every modified switch.
        for sp in plan.switch_plans:
            backend.barrier(sp.switch)

        return True, None
    except BackendError as error:
        log.error("OpenFlow execution failed (%s); rolling back", error)
        for sw, old_rules, old_c in reversed(deleted):
            if old_rules:
                try:
                    backend.add_flows(sw, old_rules, old_c)
                except BackendError as rb_err:
                    log.error("rollback add_flows failed on %s: %s", sw, rb_err)
        for sw, new_c in reversed(added):
            try:
                backend.delete_flows(sw, new_c)
            except BackendError as rb_err:
                log.error("rollback delete_flows failed on %s: %s", sw, rb_err)
        for sw in touched:
            try:
                backend.barrier(sw)
            except BackendError:
                pass
        return False, str(error)


class FakeBackend(SwitchBackend):
    """In-memory switch backend for deterministic unit tests and fault injection."""

    def __init__(
        self,
        unreachable_switches: Optional[Set[str]] = None,
        full_switches: Optional[Set[str]] = None,
        max_flows_per_switch: Optional[Dict[str, int]] = None,
        fail_delete_switches: Optional[Set[str]] = None,
        fail_barrier_switches: Optional[Set[str]] = None,
    ):
        self.flows: Dict[str, List[Tuple[int, FlowRule]]] = {}
        self.ops: List[tuple] = []
        self.unreachable_switches: Set[str] = set(unreachable_switches or ())
        self.full_switches: Set[str] = set(full_switches or ())
        self.max_flows_per_switch: Dict[str, int] = dict(max_flows_per_switch or {})
        self.fail_delete_switches: Set[str] = set(fail_delete_switches or ())
        self.fail_barrier_switches: Set[str] = set(fail_barrier_switches or ())

    def _check_reachable(self, switch: str) -> None:
        if switch in self.unreachable_switches:
            raise BackendError("switch %s is unreachable" % switch)

    def add_flows(self, switch: str, rules: Sequence[FlowRule], cookie: int) -> None:
        self._check_reachable(switch)
        if switch in self.full_switches:
            raise BackendError("flow table full on %s" % switch)
        cur = self.flows.setdefault(switch, [])
        limit = self.max_flows_per_switch.get(switch)
        if limit is not None and len(cur) + len(rules) > limit:
            raise BackendError("flow table capacity (%d) exceeded on %s" % (limit, switch))
        for r in rules:
            cur.append((int(cookie), r))
        self.ops.append(("add", switch, int(cookie), len(rules)))

    def delete_flows(self, switch: str, cookie: int) -> None:
        self._check_reachable(switch)
        if switch in self.fail_delete_switches:
            raise BackendError("delete_flows refused on %s" % switch)
        cur = self.flows.get(switch, [])
        self.flows[switch] = [(c, r) for c, r in cur if c != int(cookie)]
        self.ops.append(("delete", switch, int(cookie)))

    def barrier(self, switch: str) -> None:
        self._check_reachable(switch)
        if switch in self.fail_barrier_switches:
            raise BackendError("barrier failed on %s" % switch)
        self.ops.append(("barrier", switch))

    def dump_flows(self, switch: str) -> List[str]:
        self._check_reachable(switch)
        lines = []
        for cookie, r in self.flows.get(switch, []):
            act = ("output:%s" % r.out_port_name) if r.action == "output" else "drop"
            lines.append(
                "cookie=0x%04x,priority=%d,ip,in_port=%s,nw_src=%s,nw_dst=%s,actions=%s"
                % (cookie, r.priority, r.in_port_name, r.nw_src, r.nw_dst, act)
            )
        return lines


def parse_ofctl_show(output: str) -> Dict[str, int]:
    """Parse OpenFlow port numbers from `ovs-ofctl -O OpenFlow13 show <switch>`."""
    ports: Dict[str, int] = {}
    for line in output.splitlines():
        m = re.match(r"^\s*(\d+)\(([^)]+)\):", line)
        if m:
            ports[m.group(2)] = int(m.group(1))
    return ports


class OvsBackend(SwitchBackend):
    """Real Open vSwitch backend via `ovs-ofctl -O OpenFlow13`."""

    def __init__(self, timeout_s: float = 2.0, runner=None):
        self.timeout_s = timeout_s
        self.runner = runner or self._run_cmd
        self._port_cache: Dict[str, Dict[str, int]] = {}

    def _run_cmd(self, args: List[str], stdin_text: Optional[str] = None) -> str:
        try:
            proc = subprocess.run(
                args,
                input=stdin_text,
                capture_output=True,
                text=True,
                timeout=self.timeout_s,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as err:
            raise BackendError("ovs-ofctl failed (%s): %s" % (args[0], err)) from err
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or "").strip()
            raise BackendError("command %s exited %d: %s" % (" ".join(args), proc.returncode, detail))
        return proc.stdout

    def discover_ports(self, switch: str, refresh: bool = False) -> Dict[str, int]:
        if refresh or switch not in self._port_cache:
            out = self.runner(["ovs-ofctl", "-O", "OpenFlow13", "show", switch], None)
            ports = parse_ofctl_show(out)
            if not ports:
                raise BackendError("no OpenFlow ports discovered on %s" % switch)
            self._port_cache[switch] = ports
        return self._port_cache[switch]

    def _format_rule(self, rule: FlowRule, cookie: int, ports: Dict[str, int]) -> str:
        if rule.in_port_name not in ports:
            ports = self.discover_ports(rule.switch, refresh=True)
        if rule.in_port_name not in ports:
            raise BackendError("port %s not found on %s" % (rule.in_port_name, rule.switch))
        in_num = ports[rule.in_port_name]
        if rule.action == "output":
            if rule.out_port_name not in ports:
                raise BackendError("port %s not found on %s" % (rule.out_port_name, rule.switch))
            action_str = "output:%d" % ports[rule.out_port_name]
        else:
            action_str = "drop"
        return (
            "cookie=0x%04x,priority=%d,ip,in_port=%d,nw_src=%s,nw_dst=%s,actions=%s"
            % (int(cookie), rule.priority, in_num, rule.nw_src, rule.nw_dst, action_str)
        )

    def add_flows(self, switch: str, rules: Sequence[FlowRule], cookie: int) -> None:
        if not rules:
            return
        ports = self.discover_ports(switch)
        lines = [self._format_rule(r, cookie, ports) for r in rules]
        body = "\n".join(lines) + "\n"
        self.runner(["ovs-ofctl", "-O", "OpenFlow13", "--bundle", "add-flows", switch, "-"], body)

    def delete_flows(self, switch: str, cookie: int) -> None:
        self.runner(
            ["ovs-ofctl", "-O", "OpenFlow13", "del-flows", switch, "cookie=0x%04x/-1" % int(cookie)],
            None,
        )

    def barrier(self, switch: str) -> None:
        # ovs-ofctl sends OFPBarrierRequest per flow-mod; dump-flows verifies the
        # switch responds over OpenFlow 1.3 after all updates are applied.
        self.runner(["ovs-ofctl", "-O", "OpenFlow13", "dump-flows", switch], None)

    def dump_flows(self, switch: str) -> List[str]:
        out = self.runner(["ovs-ofctl", "-O", "OpenFlow13", "dump-flows", switch], None)
        return [line.strip() for line in out.splitlines() if "cookie=" in line]
