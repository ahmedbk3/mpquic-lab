# L3 agent: risk-aware multipath scheduler

L3 proposes a traffic split (`PROPOSAL`) every decision step (`100 ms` default) using `common/cost.py` over paths that are both admissible (L4) and available (L2). L3 only proposes; L5 returns `VERDICT`, and L3 applies the split contained in `VERDICT` through an `Applier`.

## Files

| File | Role |
|---|---|
| `config.py` | Step cadence, cost weights, high-risk floor/cap, and 3 anti-oscillation guards (all `[to calibrate]`) |
| `scheduler.py` | Pure scheduling logic: freshness/TTL, inverse-cost weighting, hysteresis, step/delay limits, `apply_verdict` |
| `messages.py` | Builds `PROPOSAL` (annex B.4) and `EVENT no_path`, validates against `common/schema.json` |
| `applier.py` | Abstract `Applier`, default `LogApplier`, and `PicoquicApplier` stub for stage S6 |
| `l3_agent.py` | Periodic ZeroMQ agent + `--no-bus` offline demo |
| `tests/test_l3.py` | Unit tests (no Mininet or ZeroMQ required) |
| `../../common/cost.py` | Shared weighted-cost calculation (used by L3 and L4) |

## Share formula and anti-oscillation guards

* **Inverse-cost weighting**: for each eligible path `i`, `w_i = 1 / (cost_i + cost_epsilon)` (`cost_epsilon = 0.03`), then `share_i = 100 * w_i / sum_j(w_j)`.
* **High-risk floor/cap**: when `risk >= 0.40` (aligned with L5) and safe alternatives exist, the risky path's target share is kept inside `[high_risk_floor_share=10, high_risk_cap_share=20]` so L1 keeps observing it and it can recover.
* **Three anti-oscillation guards**:
  1. Max change per step: `max_change_points = 10` (gradual shift, `<= L5`'s `20`).
  2. Minimum delay between important changes (`>= 5` points): `min_change_interval_ms = 200` ms.
  3. Hysteresis: `degrade` enters at `risk >= 0.30` or `cost >= 0.45`, leaves at `risk <= 0.15` and `cost <= 0.30`; `prefer` switches only with a `0.05` cost margin.

## Run (from repository root; `/lab` inside the container)

```bash
python3 -m unittest agents.l3.tests.test_l3 -v     # unit tests
python3 -m agents.l3.l3_agent --no-bus              # offline demo (prints JSON)
python3 -m agents.l3.l3_agent                       # on the ZeroMQ bus
```

## How to link your agent

1. Connect to the shared proxy in [common/bus.py](../../common/bus.py) (`PUB` -> `tcp://127.0.0.1:5555`, `SUB` -> `tcp://127.0.0.1:5556`) using two frames `[msg_type, json]`.
2. **To feed L3**: publish `ADMISSIBLE_PATHS` (L4), `PATH_STATE` (L2), `RISK` (L1), `VERDICT` (L5 with `in_reply_to = PROPOSAL.msg_id`), or `PARAMS_UPDATE` (R1).
3. **To consume L3**: subscribe to `PROPOSAL` (L5) and `EVENT` (`no_path` for R1/monitor).

### Link status

| Link | Direction | Topic(s) | Status |
|---|---|---|---|
| L4 -> L3 | Input | `ADMISSIBLE_PATHS` | **Real** (`agents/l4`) |
| L2 -> L3 | Input | `PATH_STATE` | **Real** (`agents/l2`, with `--source sim` or `--source lab`) |
| L1 -> L3 | Input | `RISK` | **Real** (`agents/l1`) or **simulated** (`tools/fake_inputs.py --mode l1`) |
| L3 <-> L5 | Output / Input | `PROPOSAL` / `VERDICT` | **Real** (`agents/l5`) |
| R1 -> L3 | Input | `PARAMS_UPDATE` | **Not implemented yet** (uses `params_version = 1` defaults) |
| L3 -> Picoquic | Output | `Applier.apply()` | **Simulated** (`LogApplier`); `PicoquicApplier` is a stub for stage S6 |

## Assumptions to confirm with the team

1. **Single available path**: overrides the gradual `max_change_points` limit so a failed/excluded path immediately drops to `0%` and the sole healthy path receives `100%`.
2. **Missing/stale `PATH_STATE` or `ADMISSIBLE_PATHS`**: once `ttl_ms` expires, L3 logs it and treats that path as absent/unavailable; if zero paths remain, L3 emits `EVENT no_path` once and keeps `last_applied_split` (never `0/0`).
3. **`cost_epsilon` and normalization scales**: `rtt_ref_ms=40.0`, `loss_ref_pct=2.0`, `cost_epsilon=0.03`, and weights `{delay: 0.50, loss: 0.30, bandwidth: 0.05, risk: 0.15}` are calibrated for the `dual-fiber` / `SimulatedSource` regime and marked `[to calibrate]`.
4. **`PicoquicApplier`**: depends on stage S6 multipath picoquic integration.
