# L4 agent: SDN admissible paths

L4 computes the admissible routes between `h1` and `h2` using a weighted graph (`common/cost.py` + `networkx.shortest_simple_paths`). It performs no learning and recomputes **only** on startup or events (`path_down`, `path_degraded`, `risk_high` / very high risk, `topology_change`, `PARAMS_UPDATE`).

## Files

| File | Role |
|---|---|
| `config.py` | Topology (`h1`, `sA`, `sB`, `h2` from `topo.py`), `k_paths`, `risk_exclusion_threshold`, cost weights, republish period (all `[to calibrate]`) |
| `graph.py` | Pure graph logic: `recompute`, `process_message`, `apply_port_status` (`TODO` OpenFlow hook) |
| `messages.py` | Builds `ADMISSIBLE_PATHS` (annex B.3) and `EVENT topology_change`, validates against `common/schema.json` |
| `l4_agent.py` | Event-driven ZeroMQ agent + periodic re-publisher + `--no-bus` offline demo |
| `tests/test_l4.py` | Unit tests (no Mininet or ZeroMQ required) |
| `../../common/cost.py` | Shared weighted-cost calculation (used by L3 and L4) |

## Run (from repository root; `/lab` inside the container)

```bash
python3 -m unittest agents.l4.tests.test_l4 -v     # unit tests
python3 -m agents.l4.l4_agent --no-bus              # offline demo (prints JSON)
python3 -m agents.l4.l4_agent                       # on the ZeroMQ bus
```

## Periodic re-publishing choice (ZeroMQ PUB/SUB)

ZeroMQ `PUB/SUB` drops messages published before a subscriber finishes connecting (`slow-joiner`). Because L4 only recomputes on startup and events, `l4_agent.py` re-publishes the current `ADMISSIBLE_PATHS` every `republish_period_s` (default `3.0 s`, `ttl_ms = 9000 ms`) **without** recomputing the graph, so late-joining L3 instances receive the active paths and detect if L4 stops.

## How to link your agent

1. Connect to the shared proxy in [common/bus.py](../../common/bus.py) (`PUB` -> `tcp://127.0.0.1:5555`, `SUB` -> `tcp://127.0.0.1:5556`) using two frames `[msg_type, json]`.
2. **To feed L4**: publish `PATH_STATE` (L2), `RISK` (L1), `EVENT` (`path_down`, `path_degraded`, `risk_high`, `topology_change`), or `PARAMS_UPDATE` (R1).
3. **To consume L4**: subscribe to `ADMISSIBLE_PATHS` (and `EVENT` for `topology_change`). Note that when zero paths are admissible, L4 publishes one `ADMISSIBLE_PATHS` message with `path_id: null, links: []`.

### Link status

| Link | Direction | Topic(s) | Status |
|---|---|---|---|
| Topology / OpenFlow port status -> L4 | Input | `config.DEFAULT_LINKS` / `apply_port_status` | **Static config** from `topo.py`; OpenFlow `OFPPortStatus` hook marked `TODO` |
| L1 -> L4 | Input | `RISK`, `EVENT risk_high` | **Real** (`agents/l1`) or **simulated** (`tools/fake_inputs.py --mode l1`) |
| L2 -> L4 | Input | `PATH_STATE`, `EVENT path_down/degraded` | **Real** (`agents/l2`, with `--source sim` or `--source lab`) |
| R1 -> L4 | Input | `PARAMS_UPDATE` | **Not implemented yet** (uses `params_version = 1` defaults) |
| L4 -> L3 | Output | `ADMISSIBLE_PATHS` | **Real** (`agents/l3` subscribes) |

## Assumptions to confirm with the team

1. **No exclusion-cause field in schema**: `common/schema.json` and annex B.3 have no field for why a path was excluded; L4 keeps exclusion causes in `L4State.excluded` and in logs.
2. **Cost attribution per link**: L2/L1 measure per path and `topo.py` only shapes `h1-switch`, so `common/cost.py` attributes path metrics to `h1-sA` / `h1-sB` and assigns `0.0` to `sA-h2` / `sB-h2`.
3. **Exclusion threshold (`0.80`)**: aligned with L1's `abandon` (`remove`) threshold so moderately risky paths (`0.40..0.80`) stay admissible for L3/L5 floor sharing and recovery.
4. **Empty `ADMISSIBLE_PATHS` representation**: emitted as `path_id: null, links: [], cost: null, decision: null` so it validates against `common/schema.json`.
