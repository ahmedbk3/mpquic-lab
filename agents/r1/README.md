# R1: distant coordination (report chapter 5)

R1 is **outside the decision loop**. It never chooses the traffic split and never
touches the switches: it only recalibrates a few parameters, for a limited time,
when something significant happens. If R1 stops, L1 to L6 continue alone.

```
 L1..L5 --EVENT--> [bus] --> relay --DEALER/ROUTER (tcp)--> R1
 L1, L3, L4, L5 <--PARAMS_UPDATE-- [bus] <-- relay <------- R1
```

| File | Content |
|---|---|
| `config.py` | Every value, tagged `[report]`, `[agents]`, `[calib]` or `[added]` |
| `policy.py` | Decisions of R1: history, correlation, weight sets, limits (pure logic) |
| `r1_agent.py` | R1 process: ROUTER socket, one answer per call |
| `relay.py` | Relay: filtering, aggregation, timeouts, states, `agent_silent`, counters |
| `messages.py` | `PARAMS_UPDATE`, `HEARTBEAT`, `EVENT agent_silent` (checked with `schema.json`) |
| `cost.py` | CPU and memory sampled every second |

## Run
```bash
python3 -m agents.r1.relay --no-bus              # offline demo, no network
python3 -m tools.bus_proxy                       # then, one terminal each:
python3 -m agents.r1.r1_agent
python3 -m agents.r1.relay                       # or --mode systematic
python3 -m tools.run_demo --no-mininet --loop-fake-l1      # everything at once
python3 -m tools.r1_cost /tmp/mpquic-logs/bus.jsonl        # cost (report 5.6)
python3 -m unittest agents.r1.tests.test_r1 -v
```
`run_demo` options: `--no-r1` (local only), `--r1-mode systematic`, `--stop-r1-at 12
--restart-r1-at 20` (degraded mode and recovery), `--r1-delay-ms 400` (slow R1).

## What R1 does with each event (table 5.4)
| Event | Answer |
|---|---|
| `risk_high` | attack weights (annex B.8: risk 0.35, lambda 0.2) |
| `risk_cleared` | default values, once no condition is left |
| `path_degraded` | confirms an attack if one is active, else quality weights (loss up) |
| `agent_disagreement` | security rule: attack weights; capacity rule: bandwidth weight up; other rules: no change |
| `path_down` | checks which paths share links; no change |
| `no_path`, `agent_silent` | logged as alert; no change |
| `topology_change` | sends the current recalibration again, if there is one |

Every call is answered: `PARAMS_UPDATE`, or an acknowledgement without change.
Lambda: slowed during an attack; after a false alarm (alarm shorter than 4 s) the
restore speeds up forgetting, and the next alert is slowed only if it persists.

## Validity and renewal (5.4)
Every `PARAMS_UPDATE` lasts 2 s. If the condition persists, the **emitter** (L1, L2,
L5) sends the event again just before expiry (`context.renewal = true`, see
`common/renewal.py`). Otherwise the agents return to their defaults (version 1).

## Relay states (5.5)
`NOMINAL` → `DEGRADED` (no answer after 2 tries, 3 slow answers in a row, or 3
unanswered HEARTBEAT) → `RECOVERY` (a probe is answered: summary of the active
events and current version) → `NOMINAL`. Late answers are ignored.

## Choices to agree with the team (not fixed by the report)
- `T_R1` is the total wait of one call (600 ms), split over 2 tries, so that the
  event is still valid (window + `T_R1`) when it is retried.
- `context.renewal` marks a second emission, so anti-repetition lets it pass.
- `R1_EXCHANGE` records on the bus are the journal copy of the relay/R1 exchanges.
  They are not part of `schema.json`.
- The "quality" and "capacity" weight sets, all ranges and delays: starting values.
- Thresholds stay at 0.40 / 0.25: the report gives no rule for when R1 moves them.
- `agent_silent` waits at least 2 s, even if the message validity is shorter.
- Leaving DEGRADED needs a probe answered faster than `T_lent`.
- L4 also applies the weights (table 5.5), although table 5.2 does not list it.

## Not done yet
- R1 on a separate Mininet host with `tc netem` (use `--listen tcp://0.0.0.0:5557`
  and `relay --r1 tcp://HOST:5557`).
- Calibration of the values, and measurements in Mininet with the real L1 model.
- Latency t4 is measured on L3 only (`VERDICT` carries no `params_version`).
