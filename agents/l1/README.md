# L1 agent: security risk of each path

L1 watches the flows on each path, estimates how likely the path is under attack,
and publishes one `RISK` message per path every 0.5 s on the bus. When a path's
risk becomes high it also publishes one `EVENT risk_high` (for R1). L1 suggests;
L3/L4 decide and L5 can veto (report 3.1, 4.1).

## Files

| File | Role |
|---|---|
| `config.py` | All parameters in one place (`Settings`): period, lambda, thresholds, 22 features |
| `risk.py` | Pure logic: flows → `p_attack` → smoothed risk R(t) → level, severity, decision |
| `messages.py` | Builds `RISK` and `EVENT risk_high`, validates them against `common/schema.json` |
| `sources.py` | Where flows come from: `ReplaySource` (test flows of merged.csv), `DatasetReplaySource` (flows recorded in the Mininet lab, with ground truth), `LabSource` (live lab) |
| `flows.py` | Live extractor: raw capture of a switch port -> flows -> the 22 CICFlowMeter features |
| `watch_flows.py` | Shows the live flows of each path (no model, no bus); can save them to CSV |
| `lab_traffic.py` | Normal QUIC traffic and attacks (UDP flood, SYN flood, scan) inside the lab; `plan` = demo loop used by `run_demo --l1 lab --traffic` |
| `l1_agent.py` | The agent: one tick per period, ZeroMQ publish/subscribe, cost measurement |
| `train.py` | Trains the calibrated Random Forest inside the container |
| `tests/test_l1.py` | 18 tests, no Mininet, no model file needed |
| `tests/test_flows.py` | 16 tests of the live extractor (incl. a real capture on loopback, as root) |
| `../../Dockerfile.l1` | Adds scikit-learn, pandas, ZeroMQ, hping3, nmap to the lab image |

## How it works (every 0.5 s, for each path)

1. **Score each flow** with the Random Forest (22 CICFlowMeter features, `log(1+x)`): 0 = normal, 1 = attack.
2. **p_attack of the path** = `min(1, max(byte share, flow share) / 0.2)`. Byte share catches floods,
   flow share catches scans; 20 % suspicious traffic means fully attacked.
3. **Risk** (report formula) `R = R·e^(−λΔt) + p_attack·(1 − e^(−λΔt))`, λ = 0.5 per second.
4. **Level with hysteresis**: degrade at 0.30 (back below 0.15), standby at 0.60 (back below 0.40),
   abandon at 0.80 (back below 0.60).
5. **Message** `RISK`: `risk`, `confidence`, `severity` (low < 0.3 ≤ medium < 0.6 ≤ high),
   `decision` (keep → `normal`, degrade and standby → `degrade`, abandon → `remove`),
   plus L1 details `p_attack`, `attack_family`, `flows`, `single_flows`, `level`, `source`
   (`replay` / `dataset` / `lab`) and, for replayed data only, `ground_truth` (used by the dashboard).

Values chosen by the sensitivity study: λ = 0.5 detects a strong flood within 1 s, removes
the path after about 3 s, and an isolated false alarm only degrades the path for ~3 s.

## Run (from the repository root; in the container this is `/lab`)

```bash
python3 -m unittest agents.l1.tests.test_l1 -v                       # tests
python3 -m agents.l1.train --data /data/merged.csv                    # train the model (once)
python3 -m agents.l1.l1_agent --data /data/merged.csv --no-bus --duration 20   # demo, prints JSON
python3 -m tools.bus_proxy                                            # the bus (once)
python3 -m tools.bus_monitor --validate                               # watch it
python3 -m agents.l1.l1_agent --data /data/merged.csv                 # replay, on the bus
python3 -m agents.l1.l1_agent --source dataset \
    --flows results/dataset/merged_dual-fiber/flows.csv --speed 2      # lab recording, on the bus
```

### With all the other agents (one command)

`tools/run_demo.py` starts the real L1 by default (`--l1 auto`), next to L2–L6, the bus and the
dashboard; see [agents/README.md](../README.md#which-l1-runs---l1). Use the `mpquic-lab:l1` image.

```bash
python3 -m tools.run_demo --no-mininet --l1 dataset --speed 2      # no Mininet needed
python3 -m tools.run_demo --scenario dual-fiber --l1 replay         # merged.csv on /data
python3 -m tools.run_demo --scenario dual-fiber --l1 lab --traffic  # live capture + attacks
```

### Model on lab flows (measured, `dual-fiber_attack_s1`, 11 543 flows)

| Flows | Scored as attack (score >= 0.5) |
|---|---|
| BENIGN (3 464) | 39 % (1 363, nearly all TCP ACK-only flows, 0 payload bytes) |
| DoS-UDP (80) | 100 % |
| PortScan (7 999) | 0 % |

So on lab traffic L1 sees a "flood_tcp" on both paths all the time and both paths end in `abandon`.
This is the model, not the integration: the dashboard shows it (truth vs alarm). Next step: retrain
with the lab flows (`results/dataset/*/flows.csv` have the same 22 features), or filter ACK-only flows.

The replay source attacks path 1 (UDP flood) from 15 s to 30 s, then sends a 1 s burst
at 45 s (false-positive test), and repeats every 60 s. Path 0 stays normal.

## Assumptions to confirm with the team

1. **Decision mapping**: standby (risk 0.60–0.80) → `degrade`, as in the annex B example
   (risk 0.62 → degrade). Only abandon (≥ 0.80) → `remove`.
2. **Severity thresholds** 0.30 / 0.60 (annex B: risk 0.62 is `high`).
3. **Extra payload fields** (`p_attack`, `attack_family`, `flows`, `level`) are allowed by the
   schema (no `additionalProperties: false`). Remove them if the team prefers.
4. **EVENT risk_high / risk_cleared**: `risk_high` when the risk goes above 0.40, `risk_cleared` when it is back below 0.25 (report 5.3). R1 can change both thresholds and lambda for a limited time; `risk_high` is sent again before they expire if the attack lasts. Two new episodes are at least 5 s apart.

## Live mode (LabSource)

L1 captures the switch port of each path that faces h2 (`sA-eth2` = path 0, `sB-eth2` = path 1,
see `config.LAB_IFACES`): it sees both directions of everything that reaches the server on that
path. It must run **as root in the same container as lab.py**.

* Flows are updated packet by packet; every 0.5 s L1 scores the flows that had packets in the
  last period, with their features **since the flow started** (like a CICFlowMeter row of a flow
  still running). Activity timeout 5 s, flow timeout 120 s, as in CICFlowMeter.
* **Single-packet flows** have no duration, so the training data never contained them (infinite
  rates were removed). They are not scored; a burst of them (`burst_rate` = 100 new ones per
  second gives p_attack = 1) is treated as a flood. To calibrate with normal traffic.
* **Flag counts**: check what the training data contains, then set `FLAG_MODE`:
  `python3 -c "import pandas as pd; print(pd.read_csv('/data/merged.csv', usecols=['SYN Flag Count','ACK Flag Count','RST Flag Count']).max())"`
  (max 1 -> "binary"; larger -> "count").
* **Packet merging**: in Mininet, Linux and picoquic send 10-60 KB blocks that are never cut into
  real packets (offloads). With `RESEGMENT = True` (default) L1 cuts every block bigger than a real
  packet (> 1472 B UDP / 1460 B TCP payload) into packets of 1252 B / 1448 B, spaced 100 µs, without
  touching the network: an approximation. Real packets are never cut. The exact alternative is to turn offloads off on every lab interface with
  `ethtool -K <iface> gso off gro off tso off tx-udp-segmentation off` and set `RESEGMENT = False`.

### Run it (three terminals)

```bash
# terminal 1: the lab, kept open by the Mininet prompt
docker run --rm -it --privileged --name lab -v /lib/modules:/lib/modules -v "$PWD":/lab \
    -v /media/sf_projet_kamel_v2/output:/data mpquic-lab:l1 python3 lab.py --scenario dual-fiber --cli
# terminal 2: inside the same container
docker exec -it lab bash
python3 -m agents.l1.watch_flows                      # check capture first
python3 -m tools.bus_proxy > /tmp/proxy.log 2>&1 &
python3 -m agents.l1.l1_agent --source lab > /tmp/l1.log 2>&1 &
python3 -m tools.bus_monitor --validate --topics RISK EVENT
# terminal 3: traffic
docker exec -it lab bash
python3 -m agents.l1.lab_traffic normal --path 0 --duration 60
python3 -m agents.l1.lab_traffic udpflood --path 0 --duration 20
```

## Not done yet

* Validate the live features against the training data (model trained on CICFlowMeter output,
  live features computed by flows.py): first experiments = normal traffic only (false alarms).
* The attacker is h1 itself (the client). A separate attacker host (h3 on sA) is still to add.
* Retrain/test on the Multipath QUIC dataset generated in Mininet, ideally recorded with the
  same extractor (`watch_flows --csv ... --label ...`).

## How to link your agent

1. Connect to the shared proxy in [common/bus.py](../../common/bus.py) (`PUB` -> `tcp://127.0.0.1:5555`, `SUB` -> `tcp://127.0.0.1:5556`) using two frames `[msg_type, json]`.
2. **To feed L1**: publish `PATH_STATE` (L2, optional context attached to `EVENT risk_high`).
3. **To consume L1**: subscribe to `RISK` and `EVENT` (`risk_high`).

### Link status

| Link | Direction | Topic(s) | Status |
|---|---|---|---|
| Traffic source -> L1 | Input | `ReplaySource` / `DatasetReplaySource` / `LabSource` | `merged.csv` replay, **lab recording** replay, or **live** packet capture in Mininet |
| L2 -> L1 | Input | `PATH_STATE` | **Real** (`agents/l2`) |
| L1 -> L2, L3, L4, L5 | Output | `RISK`, `EVENT risk_high` | **Real**, started by `tools/run_demo.py` (default `--l1 auto`); `tools/fake_inputs.py --mode l1` is only the fallback without model/data |
| L1 -> dashboard | Output | `RISK` (+ extras), `EVENT` | **Real** (`tools/dashboard.py`, tab "L1 Security") |
| L1 -> R1 | Output | `EVENT risk_high`, `risk_cleared` | **Real** (`agents/r1`) |
| R1 -> L1 | Input | `PARAMS_UPDATE` | **Real** (uses `lambda` and `seuils` until they expire) |
