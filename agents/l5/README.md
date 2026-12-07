# L5 agent: verification and guardrails

L5 is a deterministic guardrail that verifies every `PROPOSAL` from L3 before L6 executes it.
Given the same proposal, internal state, and configuration, L5 always produces the exact same `VERDICT` (`approved`, `corrected`, or `kept`) and emits `EVENT agent_disagreement` once after `N` consecutive non-approved verdicts.

## Files

| File | Role |
|---|---|
| `config.py` | All parameters in one place (`Settings`), each marked `[to calibrate]` |
| `rules.py` | Pure deterministic logic: `verify(proposal, state, settings)` and state transitions (no ZeroMQ, no I/O) |
| `messages.py` | Builds `VERDICT` and `EVENT` messages and validates them against `common/schema.json` |
| `l5_agent.py` | The agent: subscribes/publishes on ZeroMQ, `--no-bus` offline demo |
| `tests/test_l5.py` | Unit and ZeroMQ bus tests, no Mininet needed |
| `../../tools/fake_inputs.py` | Publishes fake `PATH_STATE`, `RISK`, and `PROPOSAL` messages on the bus |
| `../../common/schema.json` | Message format v1.0 |
| `../../common/bus.py` | ZeroMQ helpers (two frames `[topic, json]`, topic = `msg_type`) |
| `../../tools/bus_proxy.py` | XSUB/XPUB proxy |
| `../../tools/bus_monitor.py` | Prints and validates messages on the bus |

## Run (from repository root; `/lab` inside the container)

```bash
python3 -m unittest agents.l5.tests.test_l5 -v          # unit + bus tests
python3 -m agents.l5.l5_agent --no-bus                   # offline demo (prints JSON)
```

On the ZeroMQ bus (4 terminals):

```bash
# Terminal 1: bus proxy
python3 -m tools.bus_proxy

# Terminal 2: monitor + schema validation
python3 -m tools.bus_monitor --validate

# Terminal 3: L5 agent (dual-fiber 100 Mbps links, 125 Mbps demand -> 80% path cap)
python3 -m agents.l5.l5_agent --scenario dual-fiber --demand 125

# Terminal 4: fake L1/L2/L3 inputs (add --no-path-state if real L2 is running)
python3 -m tools.fake_inputs
```

## How verification works

For each incoming `PROPOSAL`:

1. **Freshness & version**: if `proposal.ttl_ms` is exceeded, `payload.params_version` does not match the version in force, or `PARAMS_UPDATE` has expired, return `kept` with `last_split`.
2. **Four deterministic rules** produce an allowed share interval `[L_i, U_i]` per path:
   - `capacity`: `share_i <= floor(100 * link_capacity_i / demand)` (skipped and logged if `PATH_STATE` is missing or stale).
   - `availability`: `0%` if `PATH_STATE` reports `available: false`.
   - `security`: if fresh `RISK` has `risk >= high_risk_threshold` (or `severity == "high"` when `risk` is `null`), cap share at `max_high_risk_share` (default `20%`) with a non-zero floor `min_high_risk_share` (`1%`) unless the path is unavailable.
   - `stability`: change per step bounded by `max_change_points` (default `20`), and no change allowed before `min_steps_between_changes` (default `2`) steps after the last split change.
3. **Verdict**:
   - No rule violated -> `approved` (split unchanged).
   - Violations exist and interval intersection is non-empty -> `corrected` (proposed share of path 0 clamped into the intersection `[max(L_0, 100 - U_1), min(U_0, 100 - L_1)]`).
   - Empty intersection -> `kept` (keep `last_split`).
4. **Disagreement**: after `disagreement_threshold` (default `3`) consecutive `corrected` or `kept` verdicts, publish `EVENT agent_disagreement` once; reset the counter on the next `approved` verdict.

## Assumptions to confirm with the team

1. **Link capacities vs. L2 bandwidth**: L2's `PATH_STATE.bandwidth` is measured throughput, not physical link capacity. L5 takes per-path link capacities from `SCENARIO_CAPACITIES` in `config.py` (matching `topo.py`, e.g. 100 Mbps/path in `dual-fiber`).
2. **Demand definition**: `Settings.demand_mbps` defaults to `100.0` Mbps on the bus (so single-path failover to 100/0 remains feasible when one 100 Mbps path goes down; pass `--demand 125` to reproduce the 80% capacity cap example, or set `demand_mbps = None` to sum fresh L2 measured bandwidths).
3. **Rule priority order (TODO)**: when rules conflict (empty intersection), L5 uses strict intersection and returns `kept`. Priority order between rules is left as a `TODO` in `rules.py` until defined in the design report.
4. **Non-zero floor for risky available paths**: `min_high_risk_share = 1` (%) prevents cutting a risky-but-available path to `0%`. If `available == false`, `availability` sets `0%` and the floor is not enforced.
5. **Cooldown (`min_steps_between_changes = 2`)**: requires at least 2 decision steps from the last accepted split change before another change is permitted (`1` would disable cooldown).
6. **Rule names in `violated_rules`**: uses English names (`capacity`, `availability`, `security`, `stability`) rather than Annex B's French strings (`capacite`, `stabilite`).
7. **Schema details**: `common/schema.json` enforces the 8 common payload fields plus conditional fields for `PATH_STATE` and `EVENT`, while allowing additional payload fields for `PROPOSAL`, `VERDICT`, `EXEC_REPORT`, and `PARAMS_UPDATE` (whose shapes come from `agents/l2/tests/annex_b_examples.json`).
8. **R1 `PARAMS_UPDATE` ranges**: validates `params_version >= current`, weights in `[0, 1]` summing to `1.0`, `seuils` in `[0, 1]` with `bas <= haut` and `haut > 0`, and `lambda` in `[0, 1]`; out-of-range updates are rejected and logged.

## How to link your agent

1. Connect to the shared proxy in [common/bus.py](../../common/bus.py) (`PUB` -> `tcp://127.0.0.1:5555`, `SUB` -> `tcp://127.0.0.1:5556`) using two frames `[msg_type, json]`.
2. **To feed L5**: publish `PROPOSAL` (L3), `PATH_STATE` (L2), `RISK` (L1), `EXEC_REPORT` (L6), or `PARAMS_UPDATE` (R1).
3. **To consume L5**: subscribe to `VERDICT` (matched via `in_reply_to == PROPOSAL.msg_id`) and `EVENT` (`agent_disagreement`).

### Link status

| Link | Direction | Topic(s) | Status |
|---|---|---|---|
| L3 -> L5 | Input | `PROPOSAL` | **Real** (`agents/l3`) or **simulated** (`tools/fake_inputs.py --mode l5`) |
| L2 -> L5 | Input | `PATH_STATE` | **Real** (`agents/l2`) or **simulated** (`tools/fake_inputs.py --mode l5`) |
| L1 -> L5 | Input | `RISK` | **Real** (`agents/l1`) or **simulated** (`tools/fake_inputs.py --mode l1`) |
| L6 -> L5 | Input | `EXEC_REPORT` | **Not implemented yet** |
| R1 -> L5 | Input | `PARAMS_UPDATE` | **Not implemented yet** (uses `params_version = 1` defaults) |
| L5 -> L3 | Output | `VERDICT` | **Real** (`agents/l3` subscribes and applies) |
| L5 -> L6 / R1 | Output | `VERDICT`, `EVENT agent_disagreement` | **Not implemented yet** (visible in `tools/bus_monitor.py`) |
