# L2 agent (task S10): state of each path

L2 measures every path once per period and publishes `PATH_STATE` (one per path) and
`EVENT path_down` / `EVENT path_degraded`. It decides nothing and learns nothing
(report 3.1 and 4.2).

## Files

| File | Role |
|---|---|
| `config.py` | All parameters in one place (`Settings`), each one marked "to calibrate" |
| `path_stats.py` | Pure logic per path: smoothing 7/8-1/8, jitter, availability, confidence, degradation |
| `messages.py` | Builds `PATH_STATE` and `EVENT` messages, validates them against `common/schema.json` |
| `sources.py` | Where measurements come from: simulated, Mininet lab, (picoquic: to do with S6) |
| `l2_agent.py` | The agent: one tick per period, ZeroMQ publish/subscribe, cost measurement |
| `tests/test_l2.py` | 35 tests, no Mininet needed |
| `tests/annex_b_examples.json` | The 9 example messages of annex B, used to check the schema |
| `../../tools/check_l2.py` | Automatic check in the running lab (injects faults, prints PASS/FAIL) |
| `../../common/schema.json` | Message format v1.0 built from report tables 5.1/5.2 and annex B (the 9 annex examples validate) |
| `../../common/bus.py` | ZeroMQ helpers (proxy, publisher, subscriber) |
| `../../common/lab_host.py` | Runs commands inside a Mininet host from outside |
| `../../tools/bus_proxy.py` | The XSUB/XPUB proxy |
| `../../tools/bus_monitor.py` | Prints / validates / logs the messages on the bus |
| `../../tools/lab_faults.py` | Injects loss and cuts on a path of the running lab |
| `../../Dockerfile.l2` | Adds pyzmq, jsonschema, psutil to the existing image |

## Run (all commands from the repository root; in the container this is `/lab`)

```bash
python3 -m unittest agents.l2.tests.test_l2 -v                  # tests
python3 -m agents.l2.l2_agent --source sim --no-bus --duration 20   # demo, prints JSON
python3 -m tools.bus_proxy                                      # the bus (once)
python3 -m tools.bus_monitor --validate --log run.jsonl         # watch it
python3 -m agents.l2.l2_agent --source sim                      # simulated, on the bus
python3 -m agents.l2.l2_agent --source lab                      # real lab, on the bus
python3 -m tools.check_l2                                       # automatic lab check (3-5 min)
```

## What is measured, and how

* **RTT**: smoothed `new = 7/8 * old + 1/8 * sample`. **Jitter**: the same smoothing applied
  to `|rtt - previous rtt|`. **Loss** and **bandwidth**: same smoothing.
* **Lab source**: RTT and loss come from a `ping` on each path (QUIC multipath is not available
  before S6); bandwidth comes from the Open vSwitch byte counters of the port facing h1.
* **Available** = validated by QUIC and fewer than `missed_limit` (3) periods without measurement.
  It becomes available again as soon as measurements resume (smoothed values then restart
  from scratch and confidence is low again, like a path just activated).
* **Confidence** (0 to 1) = `samples / warmup_samples` (capped at 1), 0 when data is
  missing or stale or the path is unavailable, and slowly decreasing for a path without traffic.
* **path_down**: once, when the path goes from available to unavailable.
* **path_degraded**: smoothed loss > 2 % or smoothed RTT > 1.5 x the path's own lowest RTT,
  for 4 consecutive periods, **and** the last RISK from L1 for this path is not `high`.
  Fires once, can fire again after 4 healthy periods; never twice within 5 s.
* `ttl_ms` = 3 periods = 1500 ms with the default 0.5 s period.

## Assumptions to confirm with the team

1. **schema.json**: the report has the tables and the annex B examples but no separate file, so `common/schema.json` is built from them. If the S2 owner has a file, replace it and re-run the tests.
2. **Bus framing**: two ZeroMQ frames `[topic, json]`, topic = `msg_type`. Check the other agents do the same.
3. **Period 0.5 s**: annex C and table 3.6 leave the period, the unavailability threshold and the path_degraded thresholds "to calibrate" (owner: metrics team, at implementation). 0.5 s matches L1's cadence and the ttl 1500 ms of annex B.1; L3 steps are about 100 ms.
4. **Severity of L2 events**: `path_down` = high, `path_degraded` = medium (the report does not say).
5. **Bandwidth** = bytes in both directions on the port facing h1.
6. **sat-terr scenario**: path 1 has a 360 ms RTT, so use `--period 1.0` (a probe slower than 90 % of the period counts as lost).
7. **Port names** `sA-eth1` / `sB-eth1`: check with `ovs-ofctl -O OpenFlow13 show sA`.

## Not done yet

* `PicoquicSource` (RTT and loss from QUIC statistics): depends on S6.
* L2 does not check the `msg_id` order of the RISK messages it receives (it only uses the latest).
* `LabSource` and `tools/lab_faults.py` were only tested with a fake lab (parsers and logic), not on a real Mininet.

## How to link your agent

1. Connect to the shared proxy in [common/bus.py](../../common/bus.py) (`PUB` -> `tcp://127.0.0.1:5555`, `SUB` -> `tcp://127.0.0.1:5556`) using two frames `[msg_type, json]`.
2. **To feed L2**: publish `RISK` (L1, used to silence `path_degraded` during high security risk).
3. **To consume L2**: subscribe to `PATH_STATE` and `EVENT` (`path_down`, `path_degraded`).

### Link status

| Link | Direction | Topic(s) | Status |
|---|---|---|---|
| Measurements -> L2 | Input | `SimulatedSource` / `LabSource` / `PicoquicSource` | **Simulated** (`--source sim`), **real** (`--source lab` in Mininet), or **stub** (`PicoquicSource`, stage S6) |
| L1 -> L2 | Input | `RISK` | **Real** (`agents/l1`) or **simulated** (`tools/fake_inputs.py --mode l1`) |
| L2 -> L1, L3, L4, L5 | Output | `PATH_STATE`, `EVENT` | **Real** (`agents/l1`, `agents/l3`, `agents/l4`, `agents/l5` subscribe) |
| L2 -> R1 | Output | `EVENT` | **Real** (`agents/r1`, through its relay; `path_degraded` is sent again if it persists) |
