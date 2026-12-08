"""L1 agent: estimates the security risk of each path and publishes it (report 4.1).

Run (from the repository root, see agents/l1/README.md):
    python3 -m agents.l1.l1_agent --source replay --data /data/merged.csv --no-bus
    python3 -m agents.l1.l1_agent --source replay --data /data/merged.csv     # on the bus
    python3 -m agents.l1.l1_agent --source dataset \
        --flows results/dataset/merged_dual-fiber/flows.csv --speed 2           # lab recording

Every period, for each path: score the flows with the Random Forest, turn the
scores into p_attack, smooth it into a risk R(t), choose a level with
hysteresis, publish RISK. When a path's risk goes above the high threshold, also
publish EVENT risk_high for R1, then EVENT risk_cleared once it is below the low one.
R1 can change lambda and the two thresholds for a limited time with PARAMS_UPDATE.
L1 suggests; L3/L4 decide and L5 can veto.
"""
import argparse
import json
import logging
import signal
import sys
import threading
import time

import numpy as np

from agents.l1 import config
from agents.l1.messages import MessageBuilder, ValidationError
from agents.l1.risk import PathRisk, confidence, path_probability
from common.cost import validate_and_extract_params
from common.renewal import renewal_due

log = logging.getLogger("L1")


class FlowModel:
    """The trained Random Forest (agents/l1/model/l1_model.joblib, made by train.py)."""

    def __init__(self, path=None):
        import joblib
        bundle = joblib.load(path or config.MODEL_PATH)
        self.model = bundle["model"]
        self.features = bundle["features"]
        # Live windows are small (tens to hundreds of flows): spreading them over all
        # CPU cores costs more than it saves, so predict on one core.
        for calibrated in getattr(self.model, "calibrated_classifiers_", []):
            if hasattr(calibrated.estimator, "n_jobs"):
                calibrated.estimator.n_jobs = 1
        if hasattr(self.model, "n_jobs"):
            self.model.n_jobs = 1
        log.info("model loaded: %d features, trained with scikit-learn %s",
                 len(self.features), bundle.get("sklearn_version", "?"))

    def score(self, flows):
        if len(flows) == 0:
            return np.zeros(0)
        X = np.log1p(flows[self.features].clip(lower=0))
        return self.model.predict_proba(X)[:, 1]


def guess_family(flows, flagged):
    """Simple rule on the flagged flows (the model itself is binary)."""
    f = flows[flagged]
    if len(f) == 0:
        return "benign"
    if (f["Protocol"] == 17).mean() >= 0.5:
        return "flood_udp"
    if (f["Total Fwd Packets"] + f["Total Backward Packets"]).median() <= 2:
        return "scan"
    return "flood_tcp"


class L1Agent:
    """The logic of the agent, without any network code (so it is easy to test)."""

    def __init__(self, source, model, settings=None, path_ids=None):
        self.settings = settings or config.Settings()
        self.path_ids = list(path_ids or config.PATH_IDS)
        self.source = source
        self.source_name = getattr(source, "name", type(source).__name__)
        self.model = model
        self.builder = MessageBuilder(self.settings)
        self.paths = {pid: PathRisk(pid, self.settings) for pid in self.path_ids}
        self.last_path_state = {}   # path_id -> payload of the last PATH_STATE from L2
        self.last_event_ms = {}     # path_id -> when risk_high was last sent
        self.alarm = set()          # paths between "above high" and "below low"
        self.alerted = set()        # paths with a risk_high not yet cleared
        self.default_lam = self.settings.lam
        self.high = self.settings.event_high    # thresholds in force (R1 can change them)
        self.low = self.settings.event_low
        self.params_version = 1
        self.params_expiry_ms = None

    def handle_message(self, message, now_ms=None):
        if message.get("msg_type") == "PARAMS_UPDATE":
            self.handle_params_update(message, now_ms)
        else:
            self.handle_path_state(message)

    def handle_params_update(self, message, now_ms=None):
        """Use R1's lambda and thresholds until the ttl expires. True if accepted."""
        now = int(time.time() * 1000) if now_ms is None else int(now_ms)
        ok, version, _weights, expiry_ms, reason = validate_and_extract_params(
            message, self.params_version, now_ms=now)
        payload = message.get("payload") or {}
        lam, seuils = payload.get("lambda"), payload.get("seuils")
        if ok and lam is not None and not (isinstance(lam, (int, float)) and 0 < lam <= 1):
            ok, reason = False, "lambda=%r outside ]0, 1]" % (lam,)
        high, low = self.settings.event_high, self.settings.event_low
        if ok and seuils is not None:
            try:
                high, low = float(seuils["haut"]), float(seuils["bas"])
            except (KeyError, TypeError, ValueError):
                ok, reason = False, "seuils must give haut and bas"
            else:
                if not 0 < low < high <= 1:
                    ok, reason = False, "seuils need 0 < bas < haut <= 1"
        if not ok:
            log.warning("rejected PARAMS_UPDATE %s: %s", message.get("msg_id"), reason)
            return False
        self.params_version, self.params_expiry_ms = version, expiry_ms
        self.high, self.low = high, low
        if lam is not None:
            self.settings.lam = float(lam)      # shared with every PathRisk
        return True

    def expire_params(self, now_ms):
        """Not renewed in time: back to the default values (report 5.4)."""
        if self.params_expiry_ms is not None and now_ms > self.params_expiry_ms:
            log.info("params_version=%d expired: back to default values", self.params_version)
            self.settings.lam = self.default_lam
            self.high, self.low = self.settings.event_high, self.settings.event_low
            self.params_version, self.params_expiry_ms = 1, None

    def _risk_events(self, pid, risk_msg, now_ms):
        """risk_high / risk_cleared of one path (report 5.3 and 5.4)."""
        risk = self.paths[pid].risk
        if risk > self.high:
            self.alarm.add(pid)
        elif risk < self.low and pid in self.alarm:
            self.alarm.discard(pid)
            if pid in self.alerted:
                self.alerted.discard(pid)
                return [self.builder.risk_cleared_event(
                    pid, risk_msg["payload"], self.last_path_state.get(pid), now_ms)]
        if pid not in self.alarm:
            return []
        renewal = pid in self.alerted
        if renewal:     # send again only if R1's parameters are about to expire
            if not renewal_due(self.params_expiry_ms, self.last_event_ms.get(pid), now_ms):
                return []
            self.last_event_ms[pid] = now_ms
        elif not self._event_allowed(pid, now_ms):
            return []
        self.alerted.add(pid)
        return [self.builder.risk_high_event(
            pid, risk_msg["payload"], self.last_path_state.get(pid), now_ms, renewal)]

    def handle_path_state(self, message):
        if message.get("msg_type") == "PATH_STATE":
            self.last_path_state[message["payload"]["path_id"]] = message["payload"]

    def tick(self, now_ms, elapsed_s):
        """Score the flows of this window and return the messages to publish."""
        self.expire_params(now_ms)
        windows = self.source.read_all(self.path_ids, elapsed_s, self.settings.period_s)
        # score the flows of all paths in ONE call (each call has a fixed cost)
        present = [pid for pid in self.path_ids
                   if windows.get(pid) is not None and len(windows[pid])]
        all_scores = {}
        if present:
            import pandas as pd
            scores = self.model.score(pd.concat([windows[pid] for pid in present],
                                                ignore_index=True))
            start = 0
            for pid in present:
                all_scores[pid] = scores[start:start + len(windows[pid])]
                start += len(windows[pid])
        messages = []
        for pid in self.path_ids:
            flows = windows.get(pid)
            n = 0 if flows is None else len(flows)
            if n:
                scores = all_scores[pid]
                nbytes = (flows["Total Length of Fwd Packets"]
                          + flows["Total Length of Bwd Packets"]).to_numpy()
                p_attack, flagged = path_probability(scores, nbytes, self.settings)
                family = guess_family(flows, flagged) if p_attack >= 0.5 else "benign"
            else:
                p_attack, family = 0.0, "benign"

            # single-packet flows (live source only): never scored by the model, but a
            # burst of them (random-port flood, SYN flood without answers) is suspicious
            singles = flows.attrs.get("single_packet_flows", {}) if flows is not None else {}
            n_single = sum(singles.values())
            if n_single:
                p_burst = min(1.0, n_single / self.settings.period_s / self.settings.burst_rate)
                if p_burst > p_attack:
                    p_attack = p_burst
                    if p_burst >= 0.5:
                        family = "flood_udp" if singles.get(17, 0) >= singles.get(6, 0) else "flood_tcp"

            path = self.paths[pid]
            path.update(p_attack, now_ms)
            extra = {"p_attack": round(p_attack, 4), "attack_family": family,
                     "flows": n, "single_flows": n_single, "level": path.level_name,
                     "source": self.source_name}
            truth = flows.attrs.get("ground_truth") if flows is not None else None
            if truth is not None:
                extra["ground_truth"] = truth   # known only for replayed data (dashboard)
            try:
                risk_msg = self.builder.risk(
                    pid, path.risk, confidence(p_attack, n + n_single, self.settings),
                    path.severity, path.decision, now_ms, extra=extra)
                messages.append(risk_msg)
                messages += self._risk_events(pid, risk_msg, now_ms)
            except ValidationError as error:
                log.error("message for path %s rejected by the schema: %s", pid, error.message)
        return messages

    def _event_allowed(self, path_id, now_ms):
        last = self.last_event_ms.get(path_id)
        if last is not None and now_ms - last < self.settings.min_event_gap_s * 1000:
            return False
        self.last_event_ms[path_id] = now_ms
        return True


# ======================================================================
# Main loop (time, ZeroMQ, cost measurement), same structure as L2
# ======================================================================
def run_forever(agent, duration_s=0, use_bus=True, pub_endpoint=None, sub_endpoint=None,
                stop_event=None):
    stop = {"now": False}

    def request_stop(_signum, _frame):
        stop["now"] = True
    if threading.current_thread() is threading.main_thread():
        signal.signal(signal.SIGINT, request_stop)
        signal.signal(signal.SIGTERM, request_stop)

    pub = sub = None
    if use_bus:
        from common import bus
        pub = bus.make_publisher(pub_endpoint or bus.PUBLISH_ENDPOINT)
        sub = bus.make_subscriber(["PATH_STATE", "PARAMS_UPDATE"],
                                  sub_endpoint or bus.SUBSCRIBE_ENDPOINT)
        time.sleep(0.5)

    try:
        import psutil
        process = psutil.Process()
        process.cpu_percent(None)
    except ImportError:
        process = None

    period = agent.settings.period_s
    started = time.monotonic()
    next_tick = started
    ticks = 0
    work_times = []

    while not stop["now"]:
        if stop_event is not None and stop_event.is_set():
            break
        if duration_s and time.monotonic() - started >= duration_s:
            break
        t0 = time.monotonic()

        if use_bus:
            while True:
                message = bus.receive(sub, 0)
                if message is None:
                    break
                agent.handle_message(message)

        ticks += 1
        for message in agent.tick(int(time.time() * 1000), ticks * period):
            if use_bus:
                bus.publish(pub, message)
            else:
                print(json.dumps(message, separators=(",", ":")), flush=True)

        work_times.append(time.monotonic() - t0)
        if ticks % 20 == 0:
            log_cost(process, work_times, period)

        next_tick += period
        delay = next_tick - time.monotonic()
        if delay > 0:
            time.sleep(delay)
        else:
            log.warning("period overrun by %.0f ms", -delay * 1000)
            next_tick = time.monotonic()

    log_cost(process, work_times, period)
    if use_bus:
        time.sleep(0.2)
        pub.close()
        sub.close()


def log_cost(process, work_times, period):
    """Cost of L1 (report 5.6): time per period, CPU, memory."""
    if not work_times:
        return
    text = "%d periods, work per period: mean %.1f ms, max %.1f ms (period = %.0f ms)" % (
        len(work_times), 1000 * sum(work_times) / len(work_times),
        1000 * max(work_times), 1000 * period)
    if process is not None:
        text += ", CPU %.1f %%, memory %.0f MB" % (
            process.cpu_percent(None), process.memory_info().rss / 1e6)
    log.info(text)


def main():
    parser = argparse.ArgumentParser(description="L1 agent: security risk of each path")
    parser.add_argument("--source", choices=["replay", "dataset", "lab"], default="replay",
                        help="replay: test flows of merged.csv; dataset: flows recorded in the "
                             "Mininet lab (build_dataset.py flows.csv); lab: live capture")
    parser.add_argument("--data", default="/data/merged.csv", help="merged.csv (replay source)")
    parser.add_argument("--flows", default="results/dataset/merged_dual-fiber/flows.csv",
                        help="lab flows.csv (dataset source)")
    parser.add_argument("--speed", type=float, default=1.0,
                        help="dataset source: replay speed (2 = twice as fast)")
    parser.add_argument("--start", type=float, default=0.0,
                        help="dataset source: start N seconds into the recording")
    parser.add_argument("--model", default=None, help="model file (default agents/l1/model/)")
    parser.add_argument("--attacked-path", type=int, default=1, help="replay: path under attack")
    parser.add_argument("--period", type=float, default=None, help="period in seconds")
    parser.add_argument("--lam", type=float, default=None, help="risk decay per second")
    parser.add_argument("--duration", type=float, default=0, help="stop after N seconds (0 = never)")
    parser.add_argument("--no-bus", action="store_true", help="print messages instead of publishing")
    parser.add_argument("--pub", default=None)
    parser.add_argument("--sub", default=None)
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()

    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(name)s %(levelname)s %(message)s", stream=sys.stderr)
    settings = config.Settings()
    if args.period:
        settings.period_s = args.period
    if args.lam:
        settings.lam = args.lam
    log.info("period %.0f ms, ttl %d ms, lambda %.2f", settings.period_s * 1000,
             settings.ttl_ms, settings.lam)

    try:
        model = FlowModel(args.model)
    except FileNotFoundError:
        sys.exit("error: no model. Train it first:  python3 -m agents.l1.train --data /data/merged.csv")
    try:
        if args.source == "replay":
            from agents.l1.sources import ReplaySource
            log.info("loading replay flows from %s ...", args.data)
            source = ReplaySource(args.data, attacked_path=args.attacked_path)
        elif args.source == "dataset":
            from agents.l1.sources import DatasetReplaySource
            log.info("loading lab flows from %s ...", args.flows)
            source = DatasetReplaySource(args.flows, speed=args.speed, start_s=args.start)
            log.info("%d flows, %.0f s of recording (runs: %s), speed x%.1f",
                     len(source.flows), source.duration, ", ".join(map(str, source.runs)) or "-",
                     source.speed)
        else:
            from agents.l1.sources import LabSource
            source = LabSource()
            log.info("capturing %s", source.ifaces)
    except (FileNotFoundError, NotImplementedError, ValueError, RuntimeError, PermissionError) as error:
        sys.exit("error: %s" % error)

    run_forever(L1Agent(source, model, settings), args.duration, not args.no_bus,
                args.pub, args.sub)


if __name__ == "__main__":
    main()
