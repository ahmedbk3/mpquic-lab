# L6 agent: SDN OpenFlow execution

L6 installs and removes OpenFlow 1.3 rules on the lab switches (`sA`, `sB`) based on `VERDICT` messages from L5 and `ADMISSIBLE_PATHS` from L4. It never acts directly on L3 `PROPOSAL`s, and is the only agent that modifies switch state.

## Files

| File | Role |
|---|---|
| `config.py` | Path topology (`sA`, `sB`, port names, subnets `10.0.1.0/24` / `10.0.2.0/24`), rule priority, flags (`[to calibrate]` / `[to confirm with the team]`) |
| `planner.py` | Pure rule planning, per-switch diffing, make-before-break plan, and state tracking |
| `backend.py` | `SwitchBackend` interface, `FakeBackend` (tests + fault injection), `OvsBackend` (`ovs-ofctl -O OpenFlow13` + `--bundle` + dynamic port discovery via `show`) |
| `messages.py` | Builds `EXEC_REPORT` (annex B.6) and validates against `common/schema.json` |
| `l6_agent.py` | Event-driven ZeroMQ agent + `--no-bus` offline demo |
| `tests/test_l6.py` | Unit tests (diff, make-before-break, rollback, failure modes, schema, L5 reaction) |

## What the OpenFlow rules do (and do not do) in this testbed

- **What L6 installs**:
  - For each path in fresh `ADMISSIBLE_PATHS` (`decision != "remove"`) with `VERDICT.payload.split[pid] > 0`: two bidirectional IPv4 OpenFlow 1.3 rules on `sA`/`sB` matching `ip,in_port,nw_src,nw_dst -> output:<peer_port>`, at `priority = 10` (above `controller/l2_switch.py`'s priority `0`/`1` learning rules) with `cookie = 0x<version>` (`installed_rules` IDs `"sA-0x0001"`).
  - For removed/non-admissible paths (`split == 0` or omitted by L4): L6 deletes its old cookie rules **without** installing a drop rule (`block_removed_paths = False` default), leaving `L2Switch` fallback intact so pings keep working and L1/L2 keep observing the path.
- **What the rules do NOT do**:
  - Because paths diverge on `h1` (`h1-eth0` / `10.0.1.0/24` vs `h1-eth1` / `10.0.2.0/24`), switches `sA` and `sB` cannot choose between paths or enforce a `60/40` traffic split on their own.
  - Applying the percentage split weights (`60/40`, `80/20`, ...) happens inside Multipath Picoquic on `h1` and is deferred to **stage S6** (`agents/l3/applier.py` `PicoquicApplier`).

## Policy choices (`kept` / stale `VERDICT`, `OsKenRestBackend`)

- **`kept` or stale `VERDICT`**: causes **no** switch installation and emits **no** `EXEC_REPORT` by default (`emit_report_on_kept_or_stale = False`, logged only).
- **Idempotence**: `VERDICT` updates that do not change the logical rules on any switch (e.g., `60/40` -> `70/30` when both paths remain active) trigger no OpenFlow update.
- **`OsKenRestBackend`**: `os-ken==3.1.0` in this image does not ship `os_ken.app.ofctl_rest`, so `OvsBackend` (`ovs-ofctl -O OpenFlow13`) is used without altering `controller/l2_switch.py` or `lab.py`.

## Run (from repository root; `/lab` inside the container)

```bash
python3 -m unittest agents.l6.tests.test_l6 -v     # unit tests
python3 -m agents.l6.l6_agent --no-bus              # offline FakeBackend + rollback demo
python3 -m agents.l6.l6_agent                       # on the ZeroMQ bus with OVS
```

## How to link your agent

1. Connect to the shared proxy in [common/bus.py](../../common/bus.py) (`PUB` -> `tcp://127.0.0.1:5555`, `SUB` -> `tcp://127.0.0.1:5556`) using two frames `[msg_type, json]`.
2. **To feed L6**: publish `VERDICT` (L5) and `ADMISSIBLE_PATHS` (L4).
3. **To consume L6**: subscribe to `EXEC_REPORT` (`in_reply_to = VERDICT.msg_id`, `success`, `installed_rules`).

### Link status

| Link | Direction | Topic(s) | Status |
|---|---|---|---|
| L5 -> L6 | Input | `VERDICT` | **Real** (`agents/l5`) |
| L4 -> L6 | Input | `ADMISSIBLE_PATHS` | **Real** (`agents/l4`) |
| L6 -> L5 | Output | `EXEC_REPORT` | **Real** (`agents/l5` records `last_exec_report` and warns if `success=false`) |
| L6 -> Switches | Output | `OvsBackend` / `FakeBackend` | **Real** (`ovs-ofctl -O OpenFlow13` on `sA`/`sB` in Mininet) or **simulated** (`FakeBackend`) |
| L6 -> R1 | Output | `EXEC_REPORT` | **Not implemented yet** (no R1 agent yet) |

## Assumptions & `[to calibrate]` / `[to confirm with the team]`

1. `VERDICT` schema (`agents/l5/messages.py` / annex B.5) has `status`, `split`, `violated_rules` and **no** per-path `actions` field; L6 therefore treats `split[pid] == 0` (or absence from fresh `ADMISSIBLE_PATHS`) as path removal.
2. `block_removed_paths = False` (**to confirm with the team**): deleting L6 rules without adding a drop rule preserves `L2Switch` fallback so pings and L1/L2 probes are never interrupted.
3. `rule_priority = 10`, `default_verdict_ttl_ms = 100`, `emit_report_on_kept_or_stale = False`, `ovs_timeout_s = 2.0` (`[to calibrate]`).
4. `ovs-ofctl` 2.17 has no `barrier` subcommand; `OvsBackend.add_flows` / `delete_flows` wait for OpenFlow barrier replies internally per command, and `OvsBackend.barrier()` runs `dump-flows` to confirm switch responsiveness.
