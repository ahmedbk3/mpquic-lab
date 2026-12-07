# Multi-Agent Risk-Aware SDN Routing for Multipath QUIC

This guide explains the full multi-agent architecture (`L1`–`L6`), how to run everything in **one command**, and **exactly where to plug in Stage S6 (Multipath Picoquic) and R1 (Remote Coordination)**.

---

## 1. Architecture Overview

All agents are independent Python 3.10 processes communicating exclusively via JSON messages over a ZeroMQ `XSUB/XPUB` proxy (`common/bus.py` + `tools/bus_proxy.py`).

```text
   ┌─────────────────┐          ┌─────────────────────────┐
   │  L1 (Security)  │─────────►│                         │
   │  RISK / EVENT   │          │   L4 (SDN Path Filter)  │
   └────────┬────────┘          │   ADMISSIBLE_PATHS      │
            │                   └────────────┬────────────┘
            ▼                                │
   ┌─────────────────┐                       ▼
   │  L2 (Metrics)   │──────────►┌─────────────────────────┐
   │  PATH_STATE     │           │   L3 (MPQUIC Scheduler) │◄──── R1 (TODO:
   └─────────────────┘           │   PROPOSAL (split %)    │      PARAMS_UPDATE)
                                 └────────────┬────────────┘
                                              │
                                              ▼
                                 ┌─────────────────────────┐
                                 │   L5 (Guardrail/Verify) │
                                 │   VERDICT               │
                                 └──────┬───────────┬──────┘
                                        │           │
                     applied via        ▼           ▼
                     L3 Applier    ┌─────────┐  ┌───────────────┐
                     (TODO: S6)    │   L6    │  │ OVS Switches  │
                                   │ OpenFlow│──│ sA, sB        │
                                   └─────────┘  └───────────────┘
```

### Physical Testbed (`topo.py`)
- **Client**: `h1` (`h1-eth0` = `10.0.1.1` on Path 0; `h1-eth1` = `10.0.2.1` on Path 1)
- **Server**: `h2` (`h2-eth0` = `10.0.1.2` on Path 0; `h2-eth1` = `10.0.2.2` on Path 1)
- **Switches**: `sA` (Path 0) and `sB` (Path 1), managed by OS-Ken (`controller/l2_switch.py`)
- **Shaping**: bandwidth, delay, and loss are applied only on `h1-sA` and `h1-sB` (`sA-h2` and `sB-h2` are unshaped).

---

## 2. Implemented Components & Status

| Component | Path | Status | README |
|---|---|---|---|
| **Shared Bus & Schema** | `common/bus.py`, `common/schema.json` | Done | — |
| **Shared Cost Function** | `common/cost.py` | Done | — |
| **L1 (Security Risk)** | `agents/l1/` | Done (needs `merged.csv` or `l1_model.joblib` + `mpquic-lab:l1`) | [agents/l1/README.md](l1/README.md) |
| **L2 (Path State)** | `agents/l2/` | Done (`SimulatedSource`, `LabSource`; `PicoquicSource` stub for S6) | [agents/l2/README.md](l2/README.md) |
| **L4 (Admissible Paths)** | `agents/l4/` | Done (static topology; `OFPPortStatus` hook `TODO`) | [agents/l4/README.md](l4/README.md) |
| **L3 (Traffic Scheduler)** | `agents/l3/` | Done (`LogApplier`; `PicoquicApplier` stub for S6) | [agents/l3/README.md](l3/README.md) |
| **L5 (Verification)** | `agents/l5/` | Done (strict rule intersection; priority order `TODO`) | [agents/l5/README.md](l5/README.md) |
| **L6 (OpenFlow Execution)** | `agents/l6/` | Done (`OvsBackend` + `FakeBackend`) | [agents/l6/README.md](l6/README.md) |
| **R1 (Remote Coordination)** | — | **Not implemented yet** | See Section 6 |
| **S6 (Multipath Picoquic)** | — | **Not implemented yet** | See Section 5 |

---

## 3. Quick Start (One Command + Live Web Dashboard)

### Build the Docker image (once)
```bash
docker build -f Dockerfile.l2 -t mpquic-lab:l2 .
# If running real L1 (with scikit-learn + pandas):
docker build -f Dockerfile.l1 -t mpquic-lab:l1 .
```

### Run the full Mininet + Multi-Agent demo in ONE terminal
```bash
docker run --rm -it --privileged -p 8081:8080 \
  -v /lib/modules:/lib/modules -v "$PWD":/lab -w /lab mpquic-lab:l2 \
  python3 -m tools.run_demo --scenario dual-fiber --loop-fake-l1
```
Then open **`http://localhost:8081`** in your browser to see the live topology graph (`h1`, `sA`, `sB`, `h2`), RTT/loss/risk/cost, traffic split bars, OpenFlow cookies, and timeline.

- **Without Mininet** (fast laptop demo using `L2 --source sim` and `L6 FakeBackend`):
  ```bash
  docker run --rm -it -p 8081:8080 -v "$PWD":/lab -w /lab mpquic-lab:l2 \
    python3 -m tools.run_demo --no-mininet --loop-fake-l1
  ```
- **With real L1** (requires `agents/l1/model/l1_model.joblib` and `merged.csv`):
  ```bash
  docker run --rm -it --privileged -p 8081:8080 \
    -v /lib/modules:/lib/modules -v "$PWD":/lab -v /PATH/TO/DATA:/data -w /lab mpquic-lab:l1 \
    python3 -m tools.run_demo --scenario dual-fiber --l1 replay --data /data/merged.csv
  ```

### Run All Unit Tests
```bash
docker run --rm -v "$PWD":/lab -w /lab mpquic-lab:l2 \
  python3 -m unittest tests.test_cost tests.test_dashboard \
  agents.l2.tests.test_l2 agents.l3.tests.test_l3 \
  agents.l4.tests.test_l4 agents.l5.tests.test_l5 agents.l6.tests.test_l6 -v
```

---

## 4. Bus & Message Contract (`common/bus.py` & `common/schema.json`)

- **Endpoints**: `PUBLISH_ENDPOINT = "tcp://127.0.0.1:5555"`, `SUBSCRIBE_ENDPOINT = "tcp://127.0.0.1:5556"`.
- **Framing**: Two ZeroMQ frames `[topic, json_bytes]` where `topic == message["msg_type"]`.
- **Envelope** (validated by `common/schema.json`):
  `schema_version ("1.0")`, `msg_type`, `msg_id ("<SENDER>-000001")`, `sender`, `timestamp (ms)`, `ttl_ms`, `in_reply_to`, `payload`.
- Reference payload examples for all 9 message types are in [agents/l2/tests/annex_b_examples.json](l2/tests/annex_b_examples.json).

---

## 5. Guide for Teammates Implementing Stage S6 (Multipath Picoquic)

In this testbed, the two paths diverge at `h1` (`h1-eth0` / `10.0.1.1` vs `h1-eth1` / `10.0.2.1`), so **Multipath Picoquic on `h1`** is responsible for splitting packets across the two interfaces while **L6** manages OpenFlow rules on `sA`/`sB`.

Two exact integration hooks are already prepared for you:

### Hook 1 — Feed real QUIC metrics into L2 (`PicoquicSource`)
- **File**: [agents/l2/sources.py](l2/sources.py) (`PicoquicSource` class)
- **What to implement**: `read_all(path_ids, now_ms) -> {path_id: Sample}` returning for each path:
  - `rtt_ms`, `loss_pct` from Picoquic per-path connection stats (qlog/log/API)
  - `validated` (`True` once `PATH_CHALLENGE` succeeds)
  - `idle` (`True` when the path carried no traffic in that period)
  - `bandwidth_mbps` (can reuse `LabSource._bandwidth`)
- Then wire `--source picoquic` in `agents/l2/l2_agent.py`.

### Hook 2 — Apply L5-validated splits inside Picoquic (`PicoquicApplier`)
- **File**: [agents/l3/applier.py](l3/applier.py) (`PicoquicApplier(Applier)`)
- **What to implement**:
  ```python
  def apply(self, split: Dict[int, int], verdict: Optional[dict] = None) -> None:
      # split is e.g. {0: 80, 1: 20}, summing to 100, already approved/corrected by L5.
      # Send path weights / scheduling policy to Multipath Picoquic on h1.
  ```
- **Where it is called**: `L3Agent.handle_message` in [agents/l3/l3_agent.py](l3/l3_agent.py) automatically calls `self.applier.apply(applied, message)` whenever a `VERDICT` from L5 matches a pending `PROPOSAL`. Pass `PicoquicApplier(...)` into `L3Agent(applier=...)` (or add a CLI flag `--applier picoquic` in `l3_agent.py`).

---

## 6. Guide for Teammates Implementing R1 (Remote Coordination)

R1 is the slow supervisory loop that reacts to persistent events and tunes agent parameters via `PARAMS_UPDATE`.

### Inputs R1 should subscribe to (`EVENT` + optionally `EXEC_REPORT`)
| Event | Emitted by | Meaning |
|---|---|---|
| `risk_high` | L1 | Path risk entered `high` severity (`>= 0.60`) |
| `path_down` | L2 | Path missed `>= 3` measurement periods or lost QUIC validation |
| `path_degraded` | L2 | Sustained loss > 2% or RTT > 1.5x baseline (when risk is not high) |
| `no_path` | L3 | Zero admissible + available paths remain |
| `topology_change` | L4 | Switch port/link state changed |
| `agent_disagreement` | L5 | L3's proposals were non-approved (`corrected`/`kept`) for `N=3` consecutive steps |

### Output R1 must publish (`PARAMS_UPDATE`)
Follow Annex B.8 in [agents/l2/tests/annex_b_examples.json](l2/tests/annex_b_examples.json):
```json
{
  "schema_version": "1.0",
  "msg_type": "PARAMS_UPDATE",
  "msg_id": "R1-000001",
  "sender": "R1",
  "timestamp": 1763472031420,
  "ttl_ms": 2000,
  "in_reply_to": "L1-000483",
  "payload": {
    "path_id": 1,
    "rtt": null, "loss": null, "bandwidth": null,
    "risk": null, "confidence": null, "severity": null, "decision": null,
    "params_version": 2,
    "weights": {"delay": 0.3, "loss": 0.2, "bandwidth": 0.15, "risk": 0.35},
    "seuils": {"haut": 0.4, "bas": 0.25},
    "lambda": 0.2
  }
}
```

### Validation rules already enforced by L3, L4, and L5
When R1 publishes `PARAMS_UPDATE`:
- `params_version`: strictly monotonic integer `>= 1` and `>= current`.
  - **Important**: L5 rejects any `PROPOSAL` whose `params_version` does not match L5's active version, OR whose `PARAMS_UPDATE.ttl_ms` has expired! Keep `ttl_ms` large enough (or refresh `PARAMS_UPDATE` before expiry, or use `ttl_ms: null` if permanent).
- `weights`: keys `delay`, `loss`, `bandwidth`, `risk`, each in `[0.0, 1.0]` and summing to `1.0` (±`1e-3`). L3 and L4 automatically recompute costs using the new weights (`common/cost.py`).
- `seuils`: `haut` in `(0.0, 1.0]`, `bas` in `[0.0, 1.0]`, with `bas <= haut`. L5 updates its `high_risk_threshold` from `seuils.haut`.
- `lambda`: in `[0.0, 1.0]`.

---

## 7. Known Open Points (`TODO`s for Team Alignment)

1. **L5 rule priority (`agents/l5/rules.py`)**: Currently uses strict interval intersection (`kept` if empty). In `dual-fiber` (`RTT 10ms vs 16ms`), L3 can sit around `59/41`; if sudden high risk (`>= 0.40`, requiring `>= 80%`) or `available=false` (`100%`) arrives, strict intersection with `stability` (`max_change_points=20`, `[39, 79]`) is empty and L5 locks into `status="kept"`. Resolving the `TODO` (giving `availability` and `security` priority over `stability`) fixes this.
2. **L4 OpenFlow `OFPPortStatus` (`agents/l4/graph.py`)**: Wire OS-Ken switch port-status events into `apply_port_status(...)` so physical link cuts trigger `EVENT topology_change` directly without waiting for L2's `missed_limit`.
3. **L6 `block_removed_paths` (`agents/l6/config.py`)**: Default `False` deletes L6 rules on removed paths without installing `drop` so pings and L1/L2 probes survive. Confirm with the team whether removed paths should remain observable (`False`) or be explicitly dropped (`True`).
