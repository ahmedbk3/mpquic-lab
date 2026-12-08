"""Live web topology & multi-agent dashboard (no external dependencies).

Subscribes to all messages on the ZeroMQ bus and serves an interactive SVG
topology + split/risk monitor on http://0.0.0.0:8080 (or --port).

L1 panel: shows which L1 is running (real model in replay / dataset / lab mode, or
the scripted fake), the full RISK payload of each path (risk, p_attack, level,
attack family, flows scored, confidence), the EVENT risk_high count, a risk
timeline with the hysteresis thresholds, and, when the replayed data carries a
ground truth, L1's alarms compared with it (TP / FP / FN / TN per tick).

Run:
    python3 -m tools.dashboard --port 8080
"""
import argparse
import json
import signal
import sys
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Deque, Dict, Optional

from common import bus
from common.cost import DEFAULT_WEIGHTS


AGENTS = ["L1", "L2", "L3", "L4", "L5", "L6", "R1"]
L1_FIELDS = ("risk", "confidence", "severity", "decision", "p_attack", "attack_family",
             "flows", "single_flows", "level", "source", "ground_truth")


def l1_mode_of(payload: dict) -> str:
    """Which L1 produced a RISK message: the real agent always adds its source
    (replay / dataset / lab); the scripted fake L1 (tools/fake_inputs.py) says "fake"."""
    if payload.get("source"):
        return str(payload["source"])
    return "real" if "p_attack" in payload else "fake"


class StateStore:
    """Thread-safe snapshot of the latest state from all agents on the bus."""

    def __init__(self, max_events: int = 200, max_history: int = 160, max_l1_history: int = 240,
                 max_path_history: int = 240):
        self._lock = threading.Lock()
        self.started_ms = int(time.time() * 1000)
        self.msg_count = 0
        self.path_states: Dict[str, dict] = {}
        self.risks: Dict[str, dict] = {}
        self.admissible: Dict[str, dict] = {}
        self.last_proposal: Optional[dict] = None
        self.last_verdict: Optional[dict] = None
        self.last_exec: Optional[dict] = None
        # R1 (distant coordination) and its relay
        self.last_params: Optional[dict] = None
        self.relay_state: Optional[str] = None
        self.relay_exchanges = 0
        self.params_updates = 0
        self.events: Deque[dict] = deque(maxlen=max_events)
        self.history: Deque[dict] = deque(maxlen=max_history)
        # L1 (security agent)
        self.l1_mode: Optional[str] = None
        self.l1_history: Deque[dict] = deque(maxlen=max_l1_history)
        # per path, per RISK tick: alarm (decision != normal) vs ground truth (replayed data only)
        self.l1_confusion: Dict[str, Dict[str, int]] = {}
        self.l1_risk_high_count = 0
        # liveness of every agent (sender -> last message)
        self.agents: Dict[str, dict] = {}
        # L2 path metrics over time (one row per PATH_STATE tick) and L5 verdict counts
        self.path_history: Deque[dict] = deque(maxlen=max_path_history)
        self.verdict_counts: Dict[str, int] = {}
        self.params_history: Deque[dict] = deque(maxlen=max_history)

    def _event(self, kind: str, sender: Optional[str], summary: str) -> None:
        self.events.appendleft({"time": time.strftime("%H:%M:%S"), "kind": kind,
                                "sender": sender, "summary": summary})

    def _ingest_path_state(self, message: dict, payload: dict, now: int) -> None:
        pid = str(payload.get("path_id"))
        ts = message.get("timestamp")
        if self.path_history and self.path_history[-1]["ts"] == ts:
            row = self.path_history[-1]
        else:
            prev = self.path_history[-1] if self.path_history else {}
            row = {"ts": ts, "t_s": round((now - self.started_ms) / 1000.0, 1)}
            for t in ("0", "1"):
                for k in ("rtt", "loss", "bw"):
                    row[k + t] = prev.get(k + t)
            self.path_history.append(row)
        row["rtt" + pid] = payload.get("rtt")
        row["loss" + pid] = payload.get("loss")
        row["bw" + pid] = payload.get("bandwidth")

    def _ingest_risk(self, message: dict, payload: dict, now: int) -> None:
        pid = payload.get("path_id")
        targets = ["0", "1"] if pid is None else [str(pid)]
        entry = {k: payload.get(k) for k in L1_FIELDS}
        entry["timestamp"] = message.get("timestamp")
        entry["mode"] = l1_mode_of(payload)
        self.l1_mode = entry["mode"]
        for t in targets:
            self.risks[t] = dict(entry)

        # timeline: one row per L1 tick (all paths of a tick share the same timestamp)
        ts = message.get("timestamp")
        if self.l1_history and self.l1_history[-1]["ts"] == ts:
            row = self.l1_history[-1]
        else:
            prev = self.l1_history[-1] if self.l1_history else {}
            row = {"ts": ts, "t_s": round((now - self.started_ms) / 1000.0, 1)}
            for t in ("0", "1"):   # carry the other path over until it is updated
                for k in ("r", "p", "atk"):
                    row[k + t] = prev.get(k + t)
            self.l1_history.append(row)
        truth = payload.get("ground_truth")
        for t in targets:
            row["r" + t] = payload.get("risk")
            row["p" + t] = payload.get("p_attack")
            row["atk" + t] = None if truth is None else truth != "benign"

        # detection quality, only when the source knows the truth (replay / dataset)
        if truth is not None:
            alarm = payload.get("decision") not in (None, "normal", "prefer")
            attack = truth != "benign"
            key = ("tp" if alarm else "fn") if attack else ("fp" if alarm else "tn")
            for t in targets:
                c = self.l1_confusion.setdefault(t, {"tp": 0, "fp": 0, "fn": 0, "tn": 0})
                c[key] += 1

    def ingest(self, message: dict, now_ms: Optional[int] = None) -> None:
        now = int(time.time() * 1000) if now_ms is None else int(now_ms)
        kind = message.get("msg_type")
        payload = message.get("payload", {})

        with self._lock:
            if kind == "R1_EXCHANGE":       # journal record of the relay (not a schema message)
                self.relay_exchanges += 1
                relay = self.agents.setdefault("RELAIS", {"count": 0})
                relay["count"] += 1
                relay["last_ms"] = now
                relay["last_type"] = "R1_EXCHANGE"
                if message.get("state") != self.relay_state:
                    self.relay_state = message.get("state")
                    why = (message.get("data") or {}).get("why") if isinstance(message.get("data"), dict) else None
                    self._event("RELAY", "RELAIS", "state %s%s" % (
                        self.relay_state, " (%s)" % why if why else ""))
                return
            self.msg_count += 1
            sender = message.get("sender")
            if sender:
                agent = self.agents.setdefault(sender, {"count": 0})
                agent["count"] += 1
                agent["last_ms"] = now
                agent["last_type"] = kind
            if kind == "PATH_STATE":
                pid = payload.get("path_id")
                if pid is not None:
                    self.path_states[str(pid)] = {
                        "rtt": payload.get("rtt"),
                        "jitter": payload.get("jitter"),
                        "loss": payload.get("loss"),
                        "bandwidth": payload.get("bandwidth"),
                        "confidence": payload.get("confidence"),
                        "available": payload.get("available"),
                        "timestamp": message.get("timestamp"),
                    }
                    self._ingest_path_state(message, payload, now)
            elif kind == "RISK":
                self._ingest_risk(message, payload, now)
            elif kind == "ADMISSIBLE_PATHS":
                pid = payload.get("path_id")
                if pid is None:
                    self.admissible.clear()
                else:
                    self.admissible[str(pid)] = {
                        "links": payload.get("links", []),
                        "cost": payload.get("cost"),
                        "decision": payload.get("decision"),
                        "timestamp": message.get("timestamp"),
                    }
            elif kind == "PROPOSAL":
                self.last_proposal = {
                    "msg_id": message.get("msg_id"),
                    "split": payload.get("split", {}),
                    "actions": payload.get("actions", {}),
                    "params_version": payload.get("params_version"),
                    "timestamp": message.get("timestamp"),
                }
            elif kind == "VERDICT":
                self.last_verdict = {
                    "msg_id": message.get("msg_id"),
                    "in_reply_to": message.get("in_reply_to"),
                    "status": payload.get("status"),
                    "split": payload.get("split", {}),
                    "violated_rules": payload.get("violated_rules", []),
                    "timestamp": message.get("timestamp"),
                }
                split = payload.get("split", {})
                r0 = (self.risks.get("0") or {}).get("risk") or 0.0
                r1 = (self.risks.get("1") or {}).get("risk") or 0.0
                status = payload.get("status") or "unknown"
                self.verdict_counts[status] = self.verdict_counts.get(status, 0) + 1
                self.history.append({
                    "t_s": round((now - self.started_ms) / 1000.0, 1),
                    "s0": split.get("0", 50),
                    "s1": split.get("1", 50),
                    "r0": r0,
                    "r1": r1,
                    "status": payload.get("status"),
                })
                if payload.get("status") != "approved":
                    self._event("VERDICT", message.get("sender"), "%s -> %s (violated: %s)" % (
                        payload.get("status"), split,
                        ", ".join(payload.get("violated_rules", [])) or "none"))
            elif kind == "EXEC_REPORT":
                previous = self.last_exec
                self.last_exec = {
                    "msg_id": message.get("msg_id"),
                    "in_reply_to": message.get("in_reply_to"),
                    "success": payload.get("success"),
                    "installed_rules": payload.get("installed_rules", []),
                    "timestamp": message.get("timestamp"),
                }
                # log only failures and rule changes, so L1/L2/L3 events stay visible
                changed = (previous is None
                           or previous.get("installed_rules") != payload.get("installed_rules", []))
                if payload.get("success") is False or changed:
                    self._event("EXEC_REPORT", message.get("sender"), "success=%s rules=%s" % (
                        payload.get("success"), payload.get("installed_rules", [])))
            elif kind == "PARAMS_UPDATE":
                version = payload.get("params_version")
                ttl = message.get("ttl_ms")
                previous = (self.last_params or {}).get("params_version")
                weights = payload.get("weights")
                self.last_params = {
                    "params_version": version,
                    "weights": weights,
                    "seuils": payload.get("seuils"),
                    "lambda": payload.get("lambda"),
                    "expiry_ms": None if ttl is None else message.get("timestamp", now) + ttl,
                    "default": (weights or {}) == DEFAULT_WEIGHTS,
                    "timestamp": message.get("timestamp"),
                    "msg_id": message.get("msg_id"),
                    "in_reply_to": message.get("in_reply_to"),
                }
                self.params_updates += 1
                w = weights or {}
                self.params_history.append({
                    "t_s": round((now - self.started_ms) / 1000.0, 1), "version": version,
                    "w_delay": w.get("delay"), "w_loss": w.get("loss"),
                    "w_bandwidth": w.get("bandwidth"), "w_risk": w.get("risk"),
                    "lam": payload.get("lambda")})
                if version != previous:      # renewals are not repeated in the log
                    self._event("PARAMS_UPDATE", message.get("sender"),
                                "%s params v%s, risk weight=%s, lambda=%s" % (
                                    "default" if self.last_params["default"] else "adjusted",
                                    version, (weights or {}).get("risk"), payload.get("lambda")))
            elif kind == "EVENT":
                event = payload.get("event")
                summary = "%s (path=%s, severity=%s)" % (
                    event, payload.get("path_id"), payload.get("severity"))
                if event == "risk_high":
                    self.l1_risk_high_count += 1
                    ctx_risk = ((payload.get("context") or {}).get("risk") or {})
                    family = (self.risks.get(str(payload.get("path_id"))) or {}).get("attack_family")
                    if ctx_risk.get("risk") is not None:
                        summary += " risk=%.2f" % ctx_risk["risk"]
                    if family and family != "benign":
                        summary += " family=%s" % family
                self._event("EVENT", message.get("sender"), summary)

    def _params_view(self, now_ms: int) -> Optional[dict]:
        """Last parameters of R1, with their mode at this instant."""
        if self.last_params is None:
            return None
        expiry = self.last_params["expiry_ms"]
        if expiry is not None and now_ms > expiry:
            mode = "expired"         # not renewed: the agents use their default values
        elif self.last_params.get("default"):
            mode = "default"
        else:
            mode = "adjusted"
        return dict(self.last_params, mode=mode)

    def snapshot(self, now_ms: Optional[int] = None) -> Dict[str, Any]:
        now = int(time.time() * 1000) if now_ms is None else int(now_ms)
        with self._lock:
            return {
                "now_ms": now,
                "params": self._params_view(now),
                "relay_state": self.relay_state,
                "params_updates": self.params_updates,
                "params_history": list(self.params_history),
                "default_weights": dict(DEFAULT_WEIGHTS),
                "relay_exchanges": self.relay_exchanges,
                "msg_count": self.msg_count,
                "agents": {name: dict(self.agents[name], age_ms=now - self.agents[name]["last_ms"])
                           for name in self.agents},
                "l1": {
                    "mode": self.l1_mode,
                    "history": list(self.l1_history),
                    "confusion": {k: dict(v) for k, v in self.l1_confusion.items()},
                    "risk_high_events": self.l1_risk_high_count,
                },
                "path_states": dict(self.path_states),
                "risks": dict(self.risks),
                "admissible": dict(self.admissible),
                "last_proposal": self.last_proposal,
                "last_verdict": self.last_verdict,
                "last_exec": self.last_exec,
                "events": list(self.events),
                "history": list(self.history),
                "path_history": list(self.path_history),
                "verdict_counts": dict(self.verdict_counts),
            }


HTML_PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>MPQUIC Risk-Aware Multi-Agent SDN Routing</title>
<style>
  :root {
    --bg: #e4eeec; --bg2: #f4efe9;
    --side: #3f5a55; --side-2: #4a6862; --side-ink: #e9f1ef; --side-muted: #a9bfba;
    --card: #ffffff; --cream: #fbf7f2; --line: #e9eeed; --dash: #dde5e3;
    --ink: #2f4a45; --muted: #8b9c98;
    --gold: #d4a72c; --gold-soft: #f6e7bf;
    --teal: #3f5a55; --aqua: #6ec6ca; --sage: #9cc5bc; --peach: #f7c59f; --pink: #ebb3b3; --lav: #cca8d8;
    --p0: #3f5a55; --p1: #d4a72c;
    --keep: #6fbf9e; --degrade: #f2b36b; --standby: #ee8a63; --abandon: #d95550;
    --radius: 22px;
    --shadow: 0 10px 30px rgba(63, 90, 85, 0.08);
  }
  * { box-sizing: border-box; }
  html, body { margin: 0; }
  body {
    font-family: "Avenir Next", "Nunito", "Segoe UI", system-ui, -apple-system, sans-serif;
    color: var(--ink);
    background: radial-gradient(circle at 0% 0%, rgba(212,167,44,0.28) 0 160px, transparent 161px),
                radial-gradient(circle at 100% 100%, rgba(156,197,188,0.45) 0 240px, transparent 241px),
                linear-gradient(135deg, var(--bg) 0%, var(--bg2) 100%);
    min-height: 100vh; padding: 28px;
  }
  .app { max-width: 1320px; margin: 0 auto; display: grid; grid-template-columns: 250px 1fr;
         background: rgba(255,255,255,0.35); border-radius: 30px; box-shadow: 0 30px 60px rgba(63,90,85,0.12); }

  /* ---- sidebar ---- */
  .side { background: var(--side); color: var(--side-ink); border-radius: 30px; padding: 26px 0 22px 0;
          display: flex; flex-direction: column; min-height: calc(100vh - 56px); position: sticky; top: 28px; }
  .brand { padding: 0 24px 22px 24px; border-bottom: 1px solid rgba(255,255,255,0.08); text-align: center; }
  .logo { width: 74px; height: 74px; margin: 0 auto 12px auto; border-radius: 50%; display: grid; place-items: center;
          background: var(--side-2); box-shadow: 0 0 0 4px var(--side), 0 0 0 6px var(--gold); }
  .brand h1 { font-size: 16px; margin: 0; letter-spacing: 0.06em; text-transform: uppercase; }
  .brand .sub { font-size: 11.5px; color: var(--side-muted); margin-top: 4px; }
  .nav { list-style: none; margin: 18px 0; padding: 0; }
  .nav li { margin: 2px 0 2px 18px; }
  .nav a { display: flex; align-items: center; gap: 14px; padding: 12px 18px; color: var(--side-ink); text-decoration: none;
           font-size: 13.5px; letter-spacing: 0.06em; text-transform: uppercase; border-radius: 24px 0 0 24px; cursor: pointer; }
  .nav a svg { width: 20px; height: 20px; stroke: var(--gold); fill: none; stroke-width: 1.7; flex: none; }
  .nav a:hover { background: rgba(255,255,255,0.06); }
  .nav a.active { background: var(--bg); color: var(--ink); font-weight: 700; position: relative; }
  .nav .badge { margin-left: auto; min-width: 20px; height: 20px; border-radius: 10px; background: var(--gold); color: #fff;
                font-size: 11px; display: grid; place-items: center; padding: 0 6px; font-weight: 700; }
  .side-label { font-size: 11px; color: var(--gold); letter-spacing: 0.12em; text-transform: uppercase; padding: 0 26px; margin: 10px 0 12px 0; }
  .agents { display: flex; flex-wrap: wrap; gap: 8px; padding: 0 22px; }
  .agent { width: 40px; height: 40px; border-radius: 50%; display: grid; place-items: center; font-size: 12px; font-weight: 700;
           background: var(--side-2); color: var(--side-muted); border: 2px solid var(--side-2); position: relative; }
  .agent.live { color: #fff; border-color: var(--keep); }
  .agent.stale { color: #fff; border-color: var(--degrade); }
  .agent.live::after, .agent.stale::after { content: ""; position: absolute; right: -1px; bottom: 1px; width: 10px; height: 10px; border-radius: 50%;
           background: var(--keep); border: 2px solid var(--side); }
  .agent.stale::after { background: var(--degrade); }
  .mode { margin: 18px 22px 0 22px; padding: 12px 14px; border-radius: 16px; background: var(--side-2); font-size: 12px; line-height: 1.4; }
  .mode b { display: block; font-size: 11px; letter-spacing: 0.1em; text-transform: uppercase; margin-bottom: 4px; }
  .mode.real b { color: var(--keep); }
  .mode.fake b { color: var(--gold); }
  .mode.silent b { color: var(--pink); }
  .side-foot { margin-top: auto; padding: 16px 26px 0 26px; font-size: 11px; color: var(--side-muted); }

  /* ---- main ---- */
  .main { padding: 26px 28px 30px 28px; min-width: 0; }
  .head { display: flex; align-items: flex-end; justify-content: space-between; margin-bottom: 18px; gap: 16px; }
  .head h2 { margin: 0; font-size: 24px; }
  .head .muted { font-size: 13px; }
  .muted { color: var(--muted); }
  .kpis { display: grid; grid-template-columns: repeat(5, 1fr); gap: 16px; margin-bottom: 20px; }
  .kpi { border-radius: var(--radius); padding: 18px 20px; position: relative; overflow: hidden; min-height: 96px; box-shadow: var(--shadow); }
  .kpi .lbl { font-size: 13px; opacity: 0.9; position: relative; }
  .kpi .val { font-size: 22px; font-weight: 800; margin-top: 8px; position: relative; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .kpi .val small { display: block; font-size: 12px; font-weight: 600; opacity: 0.85; margin-top: 3px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .kpi svg.wave { position: absolute; right: -10px; top: 0; width: 70%; height: 100%; opacity: 0.25; }
  .kpi.gold { background: var(--gold); color: #fff; }
  .kpi.teal { background: var(--teal); color: #fff; }
  .kpi.cream { background: var(--card); color: var(--ink); }
  .kpi.cream svg.wave path { stroke: var(--gold); }
  .kpi.sage { background: var(--sage); color: var(--ink); }
  .kpi.sage svg.wave path { stroke: #fff; }
  .wbar { display: grid; grid-template-columns: 90px 1fr 54px; align-items: center; gap: 10px; margin: 10px 0; font-size: 13px; }
  .wbar .track { position: relative; height: 14px; border-radius: 7px; background: var(--line); overflow: hidden; }
  .wbar .fill { position: absolute; left: 0; top: 0; bottom: 0; border-radius: 7px; transition: width .3s; }
  .wbar .def { position: absolute; top: -2px; bottom: -2px; width: 2px; background: var(--ink); opacity: .55; }

  .tab { display: none; }
  .tab.active { display: block; animation: fade 0.25s ease; }
  @keyframes fade { from { opacity: 0; transform: translateY(4px); } to { opacity: 1; transform: none; } }
  .row { display: grid; gap: 20px; margin-bottom: 20px; }
  .r-2-1 { grid-template-columns: 2fr 1fr; }
  .r-1-2 { grid-template-columns: 1fr 2fr; }
  .r-1-1 { grid-template-columns: 1fr 1fr; }
  .r-1-1-1 { grid-template-columns: 1fr 1fr 1fr; }
  .card { background: var(--card); border-radius: var(--radius); padding: 20px 22px; box-shadow: var(--shadow); min-width: 0; }
  .card.cream { background: var(--cream); }
  .card h3 { margin: 0 0 4px 0; font-size: 17px; display: flex; align-items: center; justify-content: space-between; gap: 10px; }
  .card .cap { font-size: 12.5px; color: var(--muted); margin-bottom: 14px; }
  .pill { display: inline-flex; align-items: center; gap: 6px; padding: 3px 11px; border-radius: 999px; font-size: 12px; font-weight: 700; white-space: nowrap; }
  .pill.keep, .pill.ok, .pill.low { background: #e3f3ec; color: #3b8c6b; }
  .pill.degrade, .pill.medium, .pill.warn { background: #fcefdc; color: #b9772a; }
  .pill.standby { background: #fde5da; color: #c4603a; }
  .pill.abandon, .pill.high, .pill.bad { background: #f9dedd; color: #b83f3b; }
  .pill.idle { background: #eef2f1; color: var(--muted); }
  .pill.gold { background: var(--gold-soft); color: #9a7614; }
  .dot { width: 10px; height: 10px; border-radius: 50%; display: inline-block; }

  svg text { font-family: inherit; }
  .chart { width: 100%; display: block; }
  .legend { display: flex; gap: 16px; flex-wrap: wrap; font-size: 12px; color: var(--muted); margin-top: 8px; }
  .legend span { display: inline-flex; align-items: center; gap: 6px; }
  .legend i { width: 14px; height: 4px; border-radius: 2px; display: inline-block; }

  .ring-wrap { display: flex; align-items: center; gap: 18px; }
  .stats { display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px 14px; margin-top: 14px; }
  .stat { background: var(--cream); border-radius: 14px; padding: 10px 12px; }
  .stat .k { font-size: 11.5px; color: var(--muted); }
  .stat .v { font-size: 16px; font-weight: 800; margin-top: 3px; }

  .split { height: 30px; border-radius: 15px; overflow: hidden; display: flex; background: var(--line); margin: 10px 0 6px 0; }
  .split div { display: flex; align-items: center; justify-content: center; color: #fff; font-size: 12px; font-weight: 700; transition: width 0.3s; white-space: nowrap; overflow: hidden; }

  .table { width: 100%; border-collapse: collapse; font-size: 13px; }
  .table th { text-align: left; color: var(--muted); font-weight: 600; font-size: 12px; padding: 8px 8px 10px 8px; }
  .table td { padding: 11px 8px; border-top: 1.5px dashed var(--dash); vertical-align: middle; }
  .table td.mono { font-family: ui-monospace, "SFMono-Regular", Menlo, monospace; font-size: 12px; color: var(--muted); }
  .badge-round { width: 30px; height: 30px; border-radius: 50%; display: inline-grid; place-items: center; color: #fff; font-weight: 800; font-size: 11px; }
  .chips { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 12px; }
  .chip { border: none; background: var(--cream); color: var(--ink); border-radius: 999px; padding: 6px 13px; font-size: 12px; font-weight: 700; cursor: pointer; font-family: inherit; }
  .chip.on { background: var(--teal); color: #fff; }
  .scroll { max-height: 560px; overflow-y: auto; }
  .note { font-size: 12.5px; color: var(--muted); line-height: 1.5; }
  .confusion { display: grid; grid-template-columns: repeat(4, 1fr); gap: 8px; margin-top: 12px; }
  .confusion div { border-radius: 12px; padding: 8px; text-align: center; font-size: 11px; color: var(--muted); background: var(--cream); }
  .confusion b { display: block; font-size: 17px; color: var(--ink); }
  .confusion .bad b { color: var(--abandon); }
  .confusion .warn b { color: var(--standby); }
  .empty { color: var(--muted); font-size: 13px; padding: 26px 0; text-align: center; }
  @media (max-width: 1050px) {
    .app { grid-template-columns: 1fr; }
    .side { position: static; min-height: 0; }
    .kpis, .r-2-1, .r-1-2, .r-1-1, .r-1-1-1 { grid-template-columns: 1fr; }
  }
</style>
</head>
<body>
<div class="app">
  <aside class="side">
    <div class="brand">
      <div class="logo">
        <svg width="40" height="40" viewBox="0 0 40 40"><circle cx="8" cy="20" r="5" fill="#d4a72c"/><circle cx="32" cy="20" r="5" fill="#d4a72c"/>
          <circle cx="20" cy="9" r="4" fill="#9cc5bc"/><circle cx="20" cy="31" r="4" fill="#9cc5bc"/>
          <path d="M8 20 L20 9 L32 20 M8 20 L20 31 L32 20" stroke="#e9f1ef" stroke-width="1.6" fill="none"/></svg>
      </div>
      <h1>MPQUIC Lab</h1>
      <div class="sub">Risk-aware multi-agent SDN routing</div>
    </div>
    <ul class="nav" id="nav">
      <li><a data-tab="overview" class="active"><svg viewBox="0 0 24 24"><path d="M3 11 12 4l9 7v9H3z"/><path d="M9 20v-6h6v6"/></svg>Overview</a></li>
      <li><a data-tab="security"><svg viewBox="0 0 24 24"><path d="M12 3 4 6v6c0 5 3.5 8 8 9 4.5-1 8-4 8-9V6z"/><path d="M9 12l2 2 4-4"/></svg>L1 Security<span class="badge" id="nav-risk-badge" style="display:none">!</span></a></li>
      <li><a data-tab="routing"><svg viewBox="0 0 24 24"><path d="M4 6h10a4 4 0 0 1 0 8H8a4 4 0 0 0 0 8h12"/><circle cx="4" cy="6" r="1.5"/><circle cx="20" cy="22" r="1.5"/></svg>Routing</a></li>
      <li><a data-tab="r1"><svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="3"/><path d="M12 2v4M12 18v4M2 12h4M18 12h4M5 5l3 3M16 16l3 3M19 5l-3 3M8 16l-3 3"/></svg>R1 Coordination<span class="badge" id="nav-r1-badge" style="display:none">!</span></a></li>
      <li><a data-tab="paths"><svg viewBox="0 0 24 24"><path d="M3 17c4 0 4-10 9-10s5 10 9 10"/><path d="M3 7h3M18 7h3"/></svg>Paths</a></li>
      <li><a data-tab="events"><svg viewBox="0 0 24 24"><rect x="4" y="4" width="16" height="16" rx="3"/><path d="M8 9h8M8 13h8M8 17h5"/></svg>Events<span class="badge" id="nav-ev-badge">0</span></a></li>
    </ul>
    <div class="side-label">Active agents</div>
    <div class="agents" id="agents"></div>
    <div class="mode" id="mode"><b>L1</b>waiting for RISK...</div>
    <div class="side-foot"><span id="msg-count">0</span> bus messages</div>
  </aside>

  <main class="main">
    <div class="head">
      <div><h2 id="page-title">Overview</h2><div class="muted" id="page-sub">Live view of the ZeroMQ bus</div></div>
      <div class="muted" id="clock"></div>
    </div>

    <div class="kpis">
      <div class="kpi gold"><svg class="wave" viewBox="0 0 200 100" preserveAspectRatio="none"><path d="M0 70 C40 40 70 90 110 55 S170 30 200 50" stroke="#fff" fill="none" stroke-width="1.5"/><path d="M0 85 C50 60 80 100 120 70 S180 50 200 70" stroke="#fff" fill="none" stroke-width="1.5"/></svg>
        <div class="lbl">Applied split (L5)</div><div class="val" id="kpi-split">-- / --</div></div>
      <div class="kpi teal"><svg class="wave" viewBox="0 0 200 100" preserveAspectRatio="none"><path d="M0 60 C30 30 80 80 120 45 S180 25 200 40" stroke="#fff" fill="none" stroke-width="1.5"/><path d="M0 80 C40 55 90 95 130 65 S185 45 200 60" stroke="#fff" fill="none" stroke-width="1.5"/></svg>
        <div class="lbl">Verdict status</div><div class="val" id="kpi-status">--</div></div>
      <div class="kpi teal"><svg class="wave" viewBox="0 0 200 100" preserveAspectRatio="none"><path d="M0 65 C35 35 75 85 115 50 S175 30 200 45" stroke="#fff" fill="none" stroke-width="1.5"/><path d="M0 85 C45 60 85 100 125 70 S180 50 200 65" stroke="#fff" fill="none" stroke-width="1.5"/></svg>
        <div class="lbl">Highest path risk (L1)</div><div class="val" id="kpi-risk">--</div></div>
      <div class="kpi cream"><svg class="wave" viewBox="0 0 200 100" preserveAspectRatio="none"><path d="M0 70 C40 40 70 90 110 55 S170 30 200 50" fill="none" stroke-width="1.5"/></svg>
        <div class="lbl muted">OpenFlow rules (L6)</div><div class="val" id="kpi-rules" style="font-size:14px">--</div></div>
      <div class="kpi sage"><svg class="wave" viewBox="0 0 200 100" preserveAspectRatio="none"><path d="M0 60 C30 30 80 80 120 45 S180 25 200 40" fill="none" stroke-width="1.5"/></svg>
        <div class="lbl">R1 parameters</div><div class="val" id="kpi-params" style="font-size:16px">defaults</div></div>
    </div>

    <!-- ================= OVERVIEW ================= -->
    <section class="tab active" id="tab-overview">
      <div class="row r-2-1">
        <div class="card">
          <h3>Live topology <span class="muted" style="font-size:12px;font-weight:500">colour = L1 level &bull; width = applied share</span></h3>
          <div class="cap">h1 reaches h2 over Path 0 (sA) and Path 1 (sB)</div>
          <svg id="topo" viewBox="0 0 760 300" class="chart"></svg>
        </div>
        <div class="card">
          <h3>Traffic share</h3>
          <div class="cap" id="share-cap">Applied by L6 after the L5 verdict</div>
          <svg id="donut" viewBox="0 0 220 220" class="chart" style="max-width:230px;margin:0 auto"></svg>
          <div class="legend" style="justify-content:center"><span><i style="background:var(--p0)"></i>Path 0</span><span><i style="background:var(--p1)"></i>Path 1</span></div>
        </div>
      </div>
      <div class="row r-1-2">
        <div class="card cream">
          <h3>Security at a glance</h3>
          <div class="cap">Risk R(t) computed by L1 on each path</div>
          <div style="display:flex;justify-content:space-around;gap:10px" id="mini-rings"></div>
        </div>
        <div class="card">
          <h3>Recent events <a class="pill gold" data-goto="events" style="cursor:pointer">see all</a></h3>
          <table class="table" id="recent-events"></table>
        </div>
      </div>
    </section>

    <!-- ================= L1 SECURITY ================= -->
    <section class="tab" id="tab-security">
      <div class="row r-1-1" id="l1-paths"></div>
      <div class="row">
        <div class="card">
          <h3>Risk timeline <span class="muted" style="font-size:12px;font-weight:500">shaded = ground-truth attack (replayed data only)</span></h3>
          <div class="cap">L1 Security Agent &mdash; smoothed risk per path, with the hysteresis thresholds of the levels</div>
          <svg id="risk-chart" class="chart" data-h="260" style="height:260px"></svg>
          <div class="legend"><span><i style="background:var(--p0)"></i>Path 0 risk</span><span><i style="background:var(--p1)"></i>Path 1 risk</span>
            <span><i style="background:var(--degrade)"></i>degrade 0.30</span><span><i style="background:var(--standby)"></i>standby 0.60</span><span><i style="background:var(--abandon)"></i>abandon 0.80</span></div>
        </div>
      </div>
      <div class="row r-2-1">
        <div class="card">
          <h3>p_attack per window</h3>
          <div class="cap">Share of suspicious traffic seen by the model in each 0.5 s window (before smoothing)</div>
          <svg id="pattack-chart" class="chart" data-h="190" style="height:190px"></svg>
        </div>
        <div class="card cream">
          <h3>About this L1</h3>
          <div class="note" id="l1-note"></div>
          <div style="margin-top:14px" id="l1-events"></div>
        </div>
      </div>
    </section>

    <!-- ================= ROUTING ================= -->
    <section class="tab" id="tab-routing">
      <div class="row r-1-1-1">
        <div class="card" id="card-proposal"></div>
        <div class="card" id="card-verdict"></div>
        <div class="card" id="card-exec"></div>
      </div>
      <div class="row r-2-1">
        <div class="card">
          <h3>Applied split timeline</h3>
          <div class="cap">Share of traffic per path after each L5 verdict (%)</div>
          <svg id="split-chart" class="chart" data-h="240" style="height:240px"></svg>
          <div class="legend"><span><i style="background:var(--p0)"></i>Path 0 share</span><span><i style="background:var(--p1)"></i>Path 1 share</span></div>
        </div>
        <div class="card">
          <h3>L5 verdicts</h3>
          <div class="cap">Since the dashboard started</div>
          <svg id="verdict-donut" viewBox="0 0 220 220" class="chart" style="max-width:220px;margin:0 auto"></svg>
          <div class="legend" style="justify-content:center" id="verdict-legend"></div>
        </div>
      </div>
    </section>

    <!-- ================= R1 ================= -->
    <section class="tab" id="tab-r1">
      <div class="row r-1-2">
        <div class="card" id="card-params"></div>
        <div class="card">
          <h3>Cost weights in force <span class="muted" style="font-size:12px;font-weight:500">bar = current &bull; line = default</span></h3>
          <div class="cap">Used by L3 and L4 to rank the paths (common/cost.py); R1 changes them for a limited time</div>
          <div id="weights"></div>
        </div>
      </div>
      <div class="row r-2-1">
        <div class="card">
          <h3>Recalibrations over time</h3>
          <div class="cap">One point per PARAMS_UPDATE of R1 (renewals included)</div>
          <svg id="params-chart" class="chart" data-h="230" style="height:230px"></svg>
          <div class="legend"><span><i style="background:#d95550"></i>risk weight</span><span><i style="background:#3f5a55"></i>delay</span><span><i style="background:#6ec6ca"></i>loss</span><span><i style="background:#d4a72c"></i>bandwidth</span><span><i style="background:#cca8d8"></i>lambda</span></div>
        </div>
        <div class="card cream" id="card-relay"></div>
      </div>
      <div class="row">
        <div class="card">
          <h3>Exchanges with R1</h3>
          <div class="cap">Events R1 reacts to, its PARAMS_UPDATE and the relay state changes (newest first)</div>
          <table class="table" id="r1-events"></table>
        </div>
      </div>
    </section>

    <!-- ================= PATHS ================= -->
    <section class="tab" id="tab-paths">
      <div class="row r-1-1" id="path-cards"></div>
      <div class="row r-1-1">
        <div class="card">
          <h3>RTT (ms)</h3><div class="cap">Measured by L2 on each path</div>
          <svg id="rtt-chart" class="chart" data-h="220" style="height:220px"></svg>
        </div>
        <div class="card">
          <h3>Loss (%)</h3><div class="cap">Measured by L2 on each path</div>
          <svg id="loss-chart" class="chart" data-h="220" style="height:220px"></svg>
        </div>
      </div>
    </section>

    <!-- ================= EVENTS ================= -->
    <section class="tab" id="tab-events">
      <div class="card">
        <h3>Events &amp; verdicts</h3>
        <div class="cap">EVENT messages of every agent, non-approved L5 verdicts and L6 rule changes (newest first)</div>
        <div class="chips" id="ev-chips"></div>
        <div class="scroll"><table class="table" id="all-events"></table></div>
      </div>
    </section>
  </main>
</div>

<script>
const C = {p0: '#3f5a55', p1: '#d4a72c', keep: '#6fbf9e', degrade: '#f2b36b', standby: '#ee8a63', abandon: '#d95550',
           grid: '#eef2f1', muted: '#8b9c98', ink: '#2f4a45', aqua: '#6ec6ca', sage: '#9cc5bc', pink: '#ebb3b3', peach: '#f7c59f'};
const AGENT_COLOR = {L1: '#d95550', L2: '#6ec6ca', L3: '#3f5a55', L4: '#9cc5bc', L5: '#d4a72c', L6: '#cca8d8', R1: '#ee8a63', RELAIS: '#8474a1'};
const R1_EVENTS = /risk_high|risk_cleared|path_degraded|path_down|agent_disagreement|no_path|topology_change|agent_silent/;
const SEV_CLASS = {low: 'low', medium: 'medium', high: 'high'};
const MODE = {
  replay: ['real', 'Real model', 'Replay of the merged.csv test flows'],
  dataset: ['real', 'Real model', 'Replay of flows recorded in the Mininet lab'],
  lab: ['real', 'Real model', 'Live capture on sA-eth2 / sB-eth2'],
  real: ['real', 'Real model', ''],
  fake: ['fake', 'Scripted L1', 'tools/fake_inputs.py, no model'],
};
const NOTES = {
  replay: 'Replay: benign test flows of merged.csv on both paths; UDP flood on the attacked path from 15 s to 30 s and a 1 s burst at 45 s (false-positive test), every 60 s.',
  dataset: 'Dataset replay: flows recorded in the Mininet lab (build_dataset.py) are scored by the trained model in their real time order. The ground truth comes from the run manifest, so the alarms of L1 can be checked.',
  lab: 'Live capture: L1 scores the flows seen on the switch port facing h2 of each path. No ground truth in this mode.',
  fake: 'Scripted L1: fixed RISK values (low, then high on path 1, then low). Start run_demo with --l1 replay, dataset or lab to use the trained model.',
};
const TITLES = {
  overview: ['Overview', 'Live view of the ZeroMQ bus'],
  security: ['L1 Security Agent', 'Risk of each path estimated from its flows by the trained model'],
  routing: ['Routing decisions', 'L3 proposes a split, L5 verifies it, L6 installs the OpenFlow rules'],
  r1: ['R1 Coordination', 'Distant supervisor: recalibrates the parameters for a limited time, outside the decision loop'],
  paths: ['Paths', 'L2 measurements and L4 admissible paths'],
  events: ['Events', 'Everything that happened on the bus'],
};
let S = null, tab = 'overview', evFilter = 'all';
const hover = {}, chartCache = {};
const fmt = (v, d) => (v == null ? '--' : Number(v).toFixed(d));
const esc = t => String(t == null ? '' : t).replace(/[&<>"]/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;'}[c]));
const $ = id => document.getElementById(id);

function levelOf(rk) {
  if (!rk) return null;
  if (rk.level) return rk.level;
  return rk.decision === 'remove' ? 'abandon' : (rk.decision === 'degrade' ? 'standby' : 'keep');
}

/* ---------- charts ---------- */
function smooth(pts, top, bottom) {
  if (!pts.length) return '';
  let d = `M${pts[0][0].toFixed(1)},${pts[0][1].toFixed(1)}`;
  const cl = y => Math.min(bottom, Math.max(top, y));
  for (let i = 0; i < pts.length - 1; i++) {
    const p0 = pts[i - 1] || pts[i], p1 = pts[i], p2 = pts[i + 1], p3 = pts[i + 2] || p2;
    const c1 = [p1[0] + (p2[0] - p0[0]) / 6, cl(p1[1] + (p2[1] - p0[1]) / 6)];
    const c2 = [p2[0] - (p3[0] - p1[0]) / 6, cl(p2[1] - (p3[1] - p1[1]) / 6)];
    d += ` C${c1[0].toFixed(1)},${c1[1].toFixed(1)} ${c2[0].toFixed(1)},${c2[1].toFixed(1)} ${p2[0].toFixed(1)},${p2[1].toFixed(1)}`;
  }
  return d;
}

function lineChart(id, rows, cfg) {
  chartCache[id] = [rows, cfg];
  const svg = $(id);
  // draw at the real size of the card, so text keeps its size whatever the width
  const measured = Math.round(svg.getBoundingClientRect().width || svg.parentNode.clientWidth || 0);
  if (measured < 50) {            // tab just shown, no layout yet: draw on the next frame
    requestAnimationFrame(() => { if (chartCache[id]) lineChart(id, ...chartCache[id]); });
    return;
  }
  const W = Math.max(320, measured);
  const H = parseInt(svg.dataset.h || '240', 10);
  svg.setAttribute('viewBox', `0 0 ${W} ${H}`);
  const L = 46, R = 16, T = 18, B = 28;
  if (!rows || rows.length < 2) {
    svg.innerHTML = `<text x="${W / 2}" y="${H / 2}" text-anchor="middle" fill="${C.muted}" font-size="15">${esc(cfg.empty || 'Collecting data...')}</text>`;
    return;
  }
  let yMax = cfg.yMax;
  if (yMax == null) {
    yMax = 0;
    rows.forEach(r => cfg.series.forEach(s => { const v = r[s.key]; if (v != null && v > yMax) yMax = v; }));
    yMax = yMax <= 0 ? 1 : yMax * 1.15;
  }
  const n = rows.length;
  const x = i => L + (i / (n - 1)) * (W - L - R);
  const y = v => H - B - (Math.min(yMax, Math.max(0, v)) / yMax) * (H - T - B);
  let out = '<defs>';
  cfg.series.forEach((s, k) => {
    out += `<linearGradient id="${id}-g${k}" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="${s.color}" stop-opacity="${s.area ? 0.32 : 0}"/><stop offset="100%" stop-color="${s.color}" stop-opacity="0"/></linearGradient>`;
  });
  out += '</defs>';
  // truth bands
  (cfg.bands || []).forEach(b => {
    const bw = (W - L - R) / (n - 1);
    rows.forEach((r, i) => {
      if (!r[b.key]) return;
      const y0 = b.half === 'bottom' ? (T + H - B) / 2 : T, h = (H - T - B) / 2;
      out += `<rect x="${(x(i) - bw / 2).toFixed(1)}" y="${y0.toFixed(1)}" width="${(bw + 0.5).toFixed(1)}" height="${h.toFixed(1)}" fill="${b.color}" opacity="0.16"/>`;
    });
  });
  // grid
  const ticks = 4;
  for (let t = 0; t <= ticks; t++) {
    const v = (yMax * t) / ticks;
    out += `<line x1="${L}" x2="${W - R}" y1="${y(v)}" y2="${y(v)}" stroke="${C.grid}" stroke-width="1"/>`;
    out += `<text x="${L - 10}" y="${y(v) + 4}" text-anchor="end" fill="${C.muted}" font-size="12">${cfg.yFmt ? cfg.yFmt(v) : (yMax < 1 ? v.toFixed(2) : (yMax < 3 ? v.toFixed(1) : v.toFixed(0)))}</text>`;
  }
  // x labels (seconds since start)
  const nx = Math.max(2, Math.min(8, Math.floor(W / 120)));
  for (let t = 0; t <= nx; t++) {
    const i = Math.round((t / nx) * (n - 1));
    if (rows[i] && rows[i].t_s != null) out += `<text x="${x(i)}" y="${H - 8}" text-anchor="middle" fill="${C.muted}" font-size="12">${(Math.abs(rows[i].t_s) < 0.5 ? 0 : rows[i].t_s).toFixed(0)} s</text>`;
  }
  // thresholds
  (cfg.thresholds || []).forEach(th => {
    out += `<line x1="${L}" x2="${W - R}" y1="${y(th.v)}" y2="${y(th.v)}" stroke="${th.color}" stroke-width="1.3" stroke-dasharray="5,6"/>`;
    out += `<text x="${W - R - 4}" y="${y(th.v) - 5}" text-anchor="end" fill="${th.color}" font-size="11" font-weight="700">${th.label}</text>`;
  });
  // series
  cfg.series.forEach((s, k) => {
    const pts = [];
    rows.forEach((r, i) => { if (r[s.key] != null) pts.push([x(i), y(r[s.key])]); });
    if (pts.length < 2) return;
    const line = cfg.straight ? 'M' + pts.map(q => q[0].toFixed(1) + ',' + q[1].toFixed(1)).join(' L') : smooth(pts, T, H - B);
    if (s.area) out += `<path d="${line} L${pts[pts.length - 1][0]},${H - B} L${pts[0][0]},${H - B} Z" fill="url(#${id}-g${k})"/>`;
    out += `<path d="${line}" fill="none" stroke="${s.color}" stroke-width="${s.width || 2.6}" ${s.dash ? 'stroke-dasharray="' + s.dash + '"' : ''} stroke-linecap="round"/>`;
  });
  // hover marker + bubble
  const hi = hover[id];
  if (hi != null && hi < n) {
    const r = rows[hi], hx = x(hi);
    out += `<line x1="${hx}" x2="${hx}" y1="${T}" y2="${H - B}" stroke="${C.grid}" stroke-width="2"/>`;
    const lines = [];
    cfg.series.forEach(s => {
      const v = r[s.key];
      if (v == null) return;
      out += `<circle cx="${hx}" cy="${y(v)}" r="6" fill="${s.color}" stroke="#fff" stroke-width="2.5"/>`;
      lines.push([s.color, `${s.label}: ${cfg.vFmt ? cfg.vFmt(v) : v}`]);
    });
    const bw = 170, bh = 22 + lines.length * 18;
    const bx = Math.min(W - R - bw, Math.max(L, hx - bw / 2)), by = T + 4;
    out += `<g><rect x="${bx}" y="${by}" width="${bw}" height="${bh}" rx="12" fill="${C.ink}"/>`;
    out += `<text x="${bx + 14}" y="${by + 18}" fill="#fff" font-size="12" font-weight="700">t = ${r.t_s != null ? r.t_s.toFixed(1) : '?'} s</text>`;
    lines.forEach((l, j) => { out += `<circle cx="${bx + 18}" cy="${by + 32 + j * 18}" r="4" fill="${l[0]}"/><text x="${bx + 28}" y="${by + 36 + j * 18}" fill="#e9f1ef" font-size="12">${esc(l[1])}</text>`; });
    out += '</g>';
  }
  out += `<rect x="${L}" y="${T}" width="${W - L - R}" height="${H - T - B}" fill="transparent" class="hit"/>`;
  svg.innerHTML = out;
  if (!svg.dataset.bound) {
    svg.dataset.bound = '1';
    svg.addEventListener('mousemove', ev => {
      const [rs] = chartCache[id] || [];
      if (!rs || rs.length < 2) return;
      const box = svg.getBoundingClientRect();
      const px = ((ev.clientX - box.left) / box.width) * W;
      hover[id] = Math.max(0, Math.min(rs.length - 1, Math.round(((px - L) / (W - L - R)) * (rs.length - 1))));
      lineChart(id, ...chartCache[id]);
    });
    svg.addEventListener('mouseleave', () => { delete hover[id]; if (chartCache[id]) lineChart(id, ...chartCache[id]); });
  }
}

function donut(id, parts, center, sub) {
  const svg = $(id);
  const total = parts.reduce((a, p) => a + Math.max(0, p.v), 0);
  const r = 78, cx = 110, cy = 110, circ = 2 * Math.PI * r;
  let out = `<circle cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="${C.grid}" stroke-width="30"/>`;
  let off = 0;
  if (total > 0) parts.forEach(p => {
    const len = (Math.max(0, p.v) / total) * circ;
    if (len <= 0) return;
    out += `<circle cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="${p.color}" stroke-width="${p.w || 30}" stroke-dasharray="${len} ${circ - len}" stroke-dashoffset="${-off}" transform="rotate(-90 ${cx} ${cy})" style="transition:stroke-dasharray .4s"/>`;
    off += len;
  });
  out += `<circle cx="${cx}" cy="${cy}" r="55" fill="#fff"/>`;
  out += `<text x="${cx}" y="${cy + 2}" text-anchor="middle" font-size="24" font-weight="800" fill="${C.ink}">${esc(center)}</text>`;
  out += `<text x="${cx}" y="${cy + 22}" text-anchor="middle" font-size="12" fill="${C.muted}">${esc(sub)}</text>`;
  svg.innerHTML = out;
}

function ring(value, color, label, size) {
  const sz = size || 120, r = sz / 2 - 10, c = 2 * Math.PI * r, v = Math.max(0, Math.min(1, value || 0));
  return `<svg width="${sz}" height="${sz}" viewBox="0 0 ${sz} ${sz}">
    <circle cx="${sz / 2}" cy="${sz / 2}" r="${r}" fill="none" stroke="${C.grid}" stroke-width="11"/>
    <circle cx="${sz / 2}" cy="${sz / 2}" r="${r}" fill="none" stroke="${color}" stroke-width="11" stroke-linecap="round"
      stroke-dasharray="${(v * c).toFixed(1)} ${c.toFixed(1)}" transform="rotate(-90 ${sz / 2} ${sz / 2})" style="transition:stroke-dasharray .4s"/>
    <text x="${sz / 2}" y="${sz / 2 + 4}" text-anchor="middle" font-size="${sz / 5}" font-weight="800" fill="${C.ink}">${value == null ? '--' : v.toFixed(2)}</text>
    <text x="${sz / 2}" y="${sz / 2 + sz / 6}" text-anchor="middle" font-size="11" fill="${C.muted}">${esc(label)}</text></svg>`;
}

/* ---------- shared pieces ---------- */
function renderSide(s) {
  const names = ['L1', 'L2', 'L3', 'L4', 'L5', 'L6', 'R1', 'RELAIS'];
  $('agents').innerHTML = names.map(n => {
    const a = (s.agents || {})[n];
    let cls = '', tip = n === 'RELAIS' ? 'relay of R1: no exchange yet' : 'no message yet';
    // R1 speaks only when something happens: it is not "stale" when quiet
    const quietOk = n === 'R1' || n === 'RELAIS';
    if (a) { cls = (a.age_ms < 3000 || quietOk) ? 'live' : 'stale'; tip = `${n}: ${a.count} msgs, last ${a.last_type} ${(a.age_ms / 1000).toFixed(1)} s ago`; }
    if (n === 'RELAIS' && s.relay_state && s.relay_state !== 'NOMINAL') cls = 'stale';
    return `<div class="agent ${cls}" title="${esc(tip)}">${n === 'RELAIS' ? 'RL' : n}</div>`;
  }).join('');
  const pm = s.params;
  $('nav-r1-badge').style.display = (s.relay_state && s.relay_state !== 'NOMINAL') || (pm && pm.mode === 'adjusted') ? 'grid' : 'none';
  const l1 = s.l1 || {}, a1 = (s.agents || {}).L1;
  const m = MODE[l1.mode];
  if (m) {
    const silent = a1 && a1.age_ms > 3000;
    $('mode').className = 'mode ' + (silent ? 'silent' : m[0]);
    $('mode').innerHTML = `<b>L1 &middot; ${silent ? 'silent ' + (a1.age_ms / 1000).toFixed(0) + ' s' : m[1]}</b>${esc(m[2])}`;
  } else {
    $('mode').className = 'mode';
    $('mode').innerHTML = '<b>L1</b>waiting for RISK (model loading?)';
  }
  $('msg-count').textContent = s.msg_count;
  $('nav-ev-badge').textContent = (s.events || []).length;
  const high = ['0', '1'].some(p => (s.risks[p] || {}).severity === 'high');
  $('nav-risk-badge').style.display = high ? 'grid' : 'none';
  $('clock').textContent = new Date(s.now_ms || Date.now()).toLocaleTimeString();
}

function currentSplit(s) {
  const v = s.last_verdict, p = s.last_proposal;
  const sp = (v && v.split) || (p && p.split) || {'0': 50, '1': 50};
  return [sp['0'] ?? 50, sp['1'] ?? 50];
}

function renderKpis(s) {
  const [s0, s1] = currentSplit(s);
  $('kpi-split').innerHTML = `${s0}% / ${s1}%<small>P0 / P1</small>`;
  const v = s.last_verdict;
  $('kpi-status').innerHTML = v ? `${esc(v.status)}${v.violated_rules && v.violated_rules.length ? '<small>' + esc(v.violated_rules.join(', ')) + '</small>' : ''}` : '--';
  const cand = [['0', s.risks['0']], ['1', s.risks['1']]].filter(([, r]) => r && r.risk != null);
  if (cand.length) {
    const [pid, rk] = cand.reduce((a, b) => (b[1].risk > a[1].risk ? b : a));
    $('kpi-risk').innerHTML = `${rk.risk.toFixed(2)}<small>Path ${pid} &middot; ${esc(rk.severity || '')}</small>`;
  } else $('kpi-risk').textContent = '--';
  const pm = s.params, relay = s.relay_state;
  if (!pm) $('kpi-params').innerHTML = `defaults${relay ? '<small>relay ' + esc(relay) + '</small>' : ''}`;
  else $('kpi-params').innerHTML = `${pm.mode === 'expired' ? 'defaults' : esc(pm.mode)} v${esc(pm.params_version)}` +
    `<small>${pm.mode === 'adjusted' && pm.weights ? 'risk w ' + pm.weights.risk : (pm.mode === 'expired' ? 'expired' : '')}${relay ? ' · ' + esc(relay) : ''}</small>`;
  const ex = s.last_exec;
  $('kpi-rules').innerHTML = ex ? `${esc(ex.installed_rules.join(' · ') || 'none')}<small>${ex.success ? 'installed' : 'FAILED'}</small>` : '--';
}

function eventRows(evs) {
  if (!evs.length) return '<tr><td class="empty" colspan="4">No event yet</td></tr>';
  return '<tr><th></th><th>Time</th><th>Type</th><th>Detail</th></tr>' + evs.map(e => {
    const who = e.sender || '?';
    const cls = e.kind === 'VERDICT' ? 'warn' : (e.kind === 'EXEC_REPORT' ? 'idle' :
      (e.kind === 'RELAY' ? (/NOMINAL/.test(e.summary) ? 'ok' : 'bad') :
      (e.kind === 'PARAMS_UPDATE' ? (/^adjusted/.test(e.summary) ? 'warn' : 'ok') :
      (/risk_high|no_path|path_down|agent_silent/.test(e.summary) ? 'bad' : (/risk_cleared/.test(e.summary) ? 'ok' : 'gold')))));
    return `<tr><td style="width:42px"><span class="badge-round" style="background:${AGENT_COLOR[who] || C.muted}">${esc(who === 'RELAIS' ? 'RL' : who)}</span></td>
      <td class="mono" style="width:80px">${esc(e.time)}</td><td style="width:120px"><span class="pill ${cls}">${esc(e.kind)}</span></td><td>${esc(e.summary)}</td></tr>`;
  }).join('');
}

/* ---------- tabs ---------- */
function renderOverview(s) {
  const [s0, s1] = currentSplit(s);
  const ps = s.path_states, adm = s.admissible, rk = s.risks;
  const p = s.last_proposal, acts = (p && p.actions) || {};
  const col = pid => {
    const st = ps[pid], a = adm[pid];
    if (!st || st.available === false || !a) return C.abandon;
    return C[levelOf(rk[pid])] || C.keep;
  };
  const lab = pid => {
    const st = ps[pid], r = rk[pid], a = adm[pid];
    return `RTT ${st && st.rtt != null ? st.rtt.toFixed(1) + ' ms' : '--'} · loss ${st && st.loss != null ? st.loss.toFixed(1) + '%' : '--'} · risk ${r && r.risk != null ? r.risk.toFixed(2) : '--'} · cost ${a && a.cost != null ? a.cost.toFixed(2) : 'excluded'}`;
  };
  const ex = s.last_exec;
  const rule = sw => (ex && ex.installed_rules && ex.installed_rules.find(x => x.startsWith(sw + '-'))) || 'no L6 rule';
  const w0 = Math.max(3, s0 / 7), w1 = Math.max(3, s1 / 7);
  const alert = pid => { const r = rk[pid]; const f = r && r.attack_family; return r && ((f && f !== 'benign') || r.severity === 'high') ? '⚠ ' + (f && f !== 'benign' ? f : 'risk high') : ''; };
  const dash = pid => (adm[pid] ? '' : 'stroke-dasharray="10,8"');
  $('topo').innerHTML = `
    <path d="M110 150 C 220 150, 250 75, 380 75 S 540 150, 650 150" fill="none" stroke="${col('0')}" stroke-width="${w0}" stroke-linecap="round" ${dash('0')} style="transition:all .3s"/>
    <path d="M110 150 C 220 150, 250 225, 380 225 S 540 150, 650 150" fill="none" stroke="${col('1')}" stroke-width="${w1}" stroke-linecap="round" ${dash('1')} style="transition:all .3s"/>
    <circle cx="90" cy="150" r="38" fill="#3f5a55"/><text x="90" y="148" text-anchor="middle" fill="#fff" font-size="17" font-weight="800">h1</text><text x="90" y="166" text-anchor="middle" fill="#a9bfba" font-size="11">client</text>
    <circle cx="670" cy="150" r="38" fill="#3f5a55"/><text x="670" y="148" text-anchor="middle" fill="#fff" font-size="17" font-weight="800">h2</text><text x="670" y="166" text-anchor="middle" fill="#a9bfba" font-size="11">server</text>
    <rect x="322" y="47" width="116" height="56" rx="18" fill="#fff" stroke="${C.p0}" stroke-width="2.5"/>
    <text x="380" y="71" text-anchor="middle" fill="${C.ink}" font-size="15" font-weight="800">sA · Path 0</text><text x="380" y="90" text-anchor="middle" fill="${C.muted}" font-size="11">${esc(rule('sA'))}</text>
    <rect x="322" y="197" width="116" height="56" rx="18" fill="#fff" stroke="${C.p1}" stroke-width="2.5"/>
    <text x="380" y="221" text-anchor="middle" fill="${C.ink}" font-size="15" font-weight="800">sB · Path 1</text><text x="380" y="240" text-anchor="middle" fill="${C.muted}" font-size="11">${esc(rule('sB'))}</text>
    <text x="450" y="58" fill="${C.abandon}" font-size="12" font-weight="800">${esc(alert('0'))}</text>
    <text x="450" y="208" fill="${C.abandon}" font-size="12" font-weight="800">${esc(alert('1'))}</text>
    <rect x="200" y="6" width="360" height="26" rx="13" fill="#f4f7f6"/><text x="380" y="24" text-anchor="middle" fill="${C.ink}" font-size="12">${esc((acts['0'] ? '[' + acts['0'] + '] ' : '') + lab('0'))}</text>
    <rect x="200" y="268" width="360" height="26" rx="13" fill="#f4f7f6"/><text x="380" y="286" text-anchor="middle" fill="${C.ink}" font-size="12">${esc((acts['1'] ? '[' + acts['1'] + '] ' : '') + lab('1'))}</text>`;
  donut('donut', [{v: s0, color: C.p0}, {v: s1, color: C.p1}], `${s0}/${s1}`, s.last_verdict ? 'L5 ' + s.last_verdict.status : 'waiting');
  $('share-cap').textContent = p ? `L3 proposed ${p.split['0']}/${p.split['1']} · applied after the L5 verdict` : 'Applied by L6 after the L5 verdict';
  $('mini-rings').innerHTML = ['0', '1'].map(pid => {
    const r = rk[pid], lv = levelOf(r);
    return `<div style="text-align:center">${ring(r ? r.risk : null, C[lv] || C.sage, 'Path ' + pid, 130)}
      <div><span class="pill ${lv || 'idle'}">${esc(lv || 'no data')}</span></div></div>`;
  }).join('');
  $('recent-events').innerHTML = eventRows((s.events || []).slice(0, 6));
}

function renderSecurity(s) {
  const l1 = s.l1 || {}, conf = l1.confusion || {};
  $('l1-paths').innerHTML = ['0', '1'].map(pid => {
    const r = s.risks[pid];
    const color = pid === '0' ? C.p0 : C.p1;
    if (!r) return `<div class="card"><h3><span style="color:${color}">Path ${pid}</span></h3><div class="empty">No RISK from L1 yet</div></div>`;
    const lv = levelOf(r), truth = r.ground_truth, fam = r.attack_family;
    const c = conf[pid];
    let cm = '';
    if (c) {
      const prec = c.tp + c.fp ? Math.round(100 * c.tp / (c.tp + c.fp)) + '%' : '--';
      const rec = c.tp + c.fn ? Math.round(100 * c.tp / (c.tp + c.fn)) + '%' : '--';
      const far = c.fp + c.tn ? Math.round(100 * c.fp / (c.fp + c.tn)) + '%' : '--';
      cm = `<div class="cap" style="margin:14px 0 0 0">Alarm (decision &ne; normal) vs ground truth, per tick &mdash; precision ${prec} · recall ${rec} · false-alarm rate ${far}</div>
        <div class="confusion"><div>TP<b>${c.tp}</b></div><div class="${c.fp ? 'bad' : ''}">FP<b>${c.fp}</b></div><div class="${c.fn ? 'warn' : ''}">FN<b>${c.fn}</b></div><div>TN<b>${c.tn}</b></div></div>`;
    }
    return `<div class="card">
      <h3><span style="color:${color}">Path ${pid} &middot; ${pid === '0' ? 'sA' : 'sB'}</span>
        <span>${truth != null ? `<span class="pill ${truth === 'benign' ? 'ok' : 'bad'}">truth: ${esc(truth)}</span> ` : ''}<span class="pill ${lv}">${esc(lv)}</span></span></h3>
      <div class="cap">Last RISK at ${r.timestamp ? new Date(r.timestamp).toLocaleTimeString() : '--'}</div>
      <div class="ring-wrap">${ring(r.risk, C[lv] || C.sage, 'risk R(t)', 140)}
        <div style="flex:1">
          <div class="stats" style="margin-top:0">
            <div class="stat"><div class="k">p_attack</div><div class="v">${fmt(r.p_attack, 2)}</div></div>
            <div class="stat"><div class="k">confidence</div><div class="v">${fmt(r.confidence, 2)}</div></div>
            <div class="stat"><div class="k">severity</div><div class="v"><span class="pill ${SEV_CLASS[r.severity] || 'idle'}">${esc(r.severity || '--')}</span></div></div>
            <div class="stat"><div class="k">decision → L3/L4</div><div class="v">${esc(r.decision || '--')}</div></div>
            <div class="stat"><div class="k">attack family</div><div class="v"><span class="pill ${fam && fam !== 'benign' ? 'bad' : 'ok'}">${esc(fam || '--')}</span></div></div>
            <div class="stat"><div class="k">flows · single</div><div class="v">${r.flows == null ? '--' : r.flows} · ${r.single_flows == null ? '--' : r.single_flows}</div></div>
          </div>
        </div></div>${cm}</div>`;
  }).join('');
  lineChart('risk-chart', l1.history, {
    yMax: 1, yFmt: v => v.toFixed(1), vFmt: v => Number(v).toFixed(3), empty: 'Waiting for L1 RISK messages...',
    series: [{key: 'r0', color: C.p0, label: 'Path 0', area: true}, {key: 'r1', color: C.p1, label: 'Path 1', area: true}],
    thresholds: [{v: 0.3, color: C.degrade, label: 'degrade'}, {v: 0.6, color: C.standby, label: 'standby'}, {v: 0.8, color: C.abandon, label: 'abandon'}],
    bands: [{key: 'atk0', color: C.p0, half: 'top'}, {key: 'atk1', color: C.abandon, half: 'bottom'}],
  });
  lineChart('pattack-chart', l1.history, {
    yMax: 1, yFmt: v => v.toFixed(1), vFmt: v => Number(v).toFixed(2), empty: 'Fake L1 sends no p_attack',
    series: [{key: 'p0', color: C.p0, label: 'Path 0', width: 2}, {key: 'p1', color: C.p1, label: 'Path 1', width: 2}],
  });
  $('l1-note').textContent = NOTES[l1.mode] || 'No RISK message yet.';
  $('l1-events').innerHTML = `<span class="pill gold">EVENT risk_high sent: ${l1.risk_high_events || 0}</span>`;
}

function renderRouting(s) {
  const p = s.last_proposal, v = s.last_verdict, ex = s.last_exec;
  const bar = sp => sp ? `<div class="split"><div style="width:${sp['0']}%;background:${C.p0}">${sp['0'] >= 12 ? 'P0 ' + sp['0'] + '%' : ''}</div><div style="width:${sp['1']}%;background:${C.p1}">${sp['1'] >= 12 ? 'P1 ' + sp['1'] + '%' : ''}</div></div>` : '<div class="empty">--</div>';
  $('card-proposal').innerHTML = `<h3>L3 proposal <span class="pill gold">v${p && p.params_version != null ? p.params_version : '-'}</span></h3>
    <div class="cap">${p ? esc(p.msg_id) : 'waiting'}</div>${bar(p && p.split)}
    <div class="stats" style="grid-template-columns:1fr 1fr">${['0', '1'].map(k => `<div class="stat"><div class="k">action path ${k}</div><div class="v">${esc((p && p.actions && p.actions[k]) || '--')}</div></div>`).join('')}</div>`;
  const st = v ? v.status : null;
  $('card-verdict').innerHTML = `<h3>L5 verdict ${st ? `<span class="pill ${st === 'approved' ? 'ok' : (st === 'corrected' ? 'warn' : 'bad')}">${esc(st)}</span>` : ''}</h3>
    <div class="cap">${v ? esc(v.msg_id) + ' → ' + esc(v.in_reply_to) : 'waiting'}</div>${bar(v && v.split)}
    <div class="stat"><div class="k">violated rules</div><div class="v" style="font-size:14px">${esc(v && v.violated_rules && v.violated_rules.length ? v.violated_rules.join(', ') : 'none')}</div></div>`;
  $('card-exec').innerHTML = `<h3>L6 OpenFlow ${ex ? `<span class="pill ${ex.success ? 'ok' : 'bad'}">${ex.success ? 'installed' : 'failed'}</span>` : ''}</h3>
    <div class="cap">${ex ? esc(ex.msg_id) + ' → ' + esc(ex.in_reply_to) : 'waiting'}</div>
    <table class="table"><tr><th>Switch</th><th>Rule (cookie)</th></tr>${['sA', 'sB'].map(sw => `<tr><td><b>${sw}</b></td><td class="mono">${esc((ex && ex.installed_rules.find(x => x.startsWith(sw + '-'))) || 'none')}</td></tr>`).join('')}</table>`;
  lineChart('split-chart', s.history, {
    yMax: 100, yFmt: v => v.toFixed(0) + '%', vFmt: v => v + '%', empty: 'Waiting for L5 verdicts...',
    series: [{key: 's0', color: C.p0, label: 'Path 0', area: true}, {key: 's1', color: C.p1, label: 'Path 1', area: true}],
  });
  const vc = s.verdict_counts || {};
  const vcol = {approved: C.keep, corrected: C.degrade, kept: C.abandon};
  const parts = Object.keys(vc).map(k => ({v: vc[k], color: vcol[k] || C.sage, k}));
  const tot = parts.reduce((a, b) => a + b.v, 0);
  donut('verdict-donut', parts, String(tot), 'verdicts');
  $('verdict-legend').innerHTML = parts.map(pt => `<span><i style="background:${pt.color}"></i>${esc(pt.k)} ${pt.v}</span>`).join('') || '<span>none yet</span>';
}

function renderPaths(s) {
  $('path-cards').innerHTML = ['0', '1'].map(pid => {
    const st = s.path_states[pid], a = s.admissible[pid];
    const color = pid === '0' ? C.p0 : C.p1;
    const avail = st ? (st.available ? '<span class="pill ok">available</span>' : '<span class="pill bad">down</span>') : '<span class="pill idle">no data</span>';
    return `<div class="card"><h3><span style="color:${color}">Path ${pid} &middot; ${pid === '0' ? 'h1-eth0 → sA → h2' : 'h1-eth1 → sB → h2'}</span>${avail}</h3>
      <div class="cap">${pid === '0' ? '10.0.1.1 → 10.0.1.2' : '10.0.2.1 → 10.0.2.2'}</div>
      <div class="stats">
        <div class="stat"><div class="k">RTT</div><div class="v">${fmt(st && st.rtt, 1)} ms</div></div>
        <div class="stat"><div class="k">jitter</div><div class="v">${fmt(st && st.jitter, 1)} ms</div></div>
        <div class="stat"><div class="k">loss</div><div class="v">${fmt(st && st.loss, 2)} %</div></div>
        <div class="stat"><div class="k">bandwidth</div><div class="v">${fmt(st && st.bandwidth, 1)} Mb/s</div></div>
        <div class="stat"><div class="k">L2 confidence</div><div class="v">${fmt(st && st.confidence, 2)}</div></div>
        <div class="stat"><div class="k">L4 cost</div><div class="v">${a && a.cost != null ? a.cost.toFixed(3) : 'excluded'}</div></div>
      </div>
      <div class="cap" style="margin:12px 0 0 0">L4: ${a ? 'admissible, decision <b>' + esc(a.decision) + '</b>, links ' + esc((a.links || []).join(' · ') || '--') : 'not admissible'}</div></div>`;
  }).join('');
  const ph = s.path_history;
  lineChart('rtt-chart', ph, {vFmt: v => Number(v).toFixed(1) + ' ms', empty: 'Waiting for L2 PATH_STATE...',
    series: [{key: 'rtt0', color: C.p0, label: 'Path 0', area: true}, {key: 'rtt1', color: C.p1, label: 'Path 1', area: true}]});
  lineChart('loss-chart', ph, {vFmt: v => Number(v).toFixed(2) + ' %', empty: 'Waiting for L2 PATH_STATE...',
    series: [{key: 'loss0', color: C.p0, label: 'Path 0', area: true}, {key: 'loss1', color: C.p1, label: 'Path 1', area: true}]});
}

function renderEvents(s) {
  const evs = s.events || [];
  const filters = ['all', 'L1', 'L2', 'L3', 'L4', 'L5', 'L6', 'R1', 'RELAIS'];
  $('ev-chips').innerHTML = filters.map(f => {
    const n = f === 'all' ? evs.length : evs.filter(e => e.sender === f).length;
    return `<button class="chip ${evFilter === f ? 'on' : ''}" data-f="${f}">${f === 'all' ? 'All' : (f === 'RELAIS' ? 'Relay' : f)} · ${n}</button>`;
  }).join('');
  $('all-events').innerHTML = eventRows(evFilter === 'all' ? evs : evs.filter(e => e.sender === evFilter));
}

function renderR1(s) {
  const pm = s.params, now = s.now_ms || Date.now();
  if (!pm) {
    $('card-params').innerHTML = `<h3>Parameters <span class="pill ok">defaults</span></h3>
      <div class="cap">No PARAMS_UPDATE from R1 yet: every agent uses its default values (version 1).</div>
      <div class="note">R1 answers only when an agent reports something significant (risk_high, path_degraded, agent_disagreement...).
      Start run_demo without --no-r1 to have it.</div>`;
  } else {
    const left = pm.expiry_ms == null ? null : (pm.expiry_ms - now) / 1000;
    const modeCls = pm.mode === 'adjusted' ? 'warn' : 'ok';
    const sl = pm.seuils || {};
    $('card-params').innerHTML = `<h3>Parameters <span class="pill ${modeCls}">${esc(pm.mode)}</span></h3>
      <div class="cap">${esc(pm.msg_id || '')}${pm.in_reply_to ? ' answers ' + esc(pm.in_reply_to) : ''}</div>
      <div style="display:flex;align-items:center;gap:16px">
        ${ring(left == null ? 1 : Math.max(0, left) / 2, pm.mode === 'expired' ? C.muted : (pm.mode === 'adjusted' ? C.degrade : C.keep), left == null ? 'no expiry' : (left > 0 ? left.toFixed(1) + ' s left' : 'expired'), 120)}
        <div class="stats" style="grid-template-columns:1fr 1fr;flex:1;margin:0">
          <div class="stat"><div class="k">version</div><div class="v">v${esc(pm.params_version)}</div></div>
          <div class="stat"><div class="k">lambda</div><div class="v">${fmt(pm.lambda, 2)}</div></div>
          <div class="stat"><div class="k">threshold high</div><div class="v">${fmt(sl.haut, 2)}</div></div>
          <div class="stat"><div class="k">threshold low</div><div class="v">${fmt(sl.bas, 2)}</div></div>
        </div></div>
      <div class="note" style="margin-top:12px">Each PARAMS_UPDATE is valid for a limited time; the emitter renews its event while the condition lasts, otherwise the agents go back to their defaults. ${s.params_updates || 0} PARAMS_UPDATE received.</div>`;
  }
  const w = (pm && pm.mode !== 'expired' && pm.weights) || s.default_weights || {};
  const d = s.default_weights || {};
  const wc = {risk: '#d95550', delay: '#3f5a55', loss: '#6ec6ca', bandwidth: '#d4a72c'};
  $('weights').innerHTML = ['risk', 'delay', 'loss', 'bandwidth'].map(k => {
    const v = w[k], dv = d[k];
    const diff = v != null && dv != null && Math.abs(v - dv) > 1e-6 ? ` <span class="pill ${v > dv ? 'warn' : 'idle'}" style="font-size:11px">${v > dv ? '+' : ''}${(v - dv).toFixed(2)}</span>` : '';
    return `<div class="wbar"><b style="font-weight:700">${k}</b><div class="track"><div class="fill" style="width:${((v || 0) * 100).toFixed(1)}%;background:${wc[k]}"></div>
      ${dv != null ? `<div class="def" style="left:${(dv * 100).toFixed(1)}%"></div>` : ''}</div><span>${fmt(v, 2)}${diff}</span></div>`;
  }).join('');
  lineChart('params-chart', s.params_history, {
    yMax: 1, yFmt: v => v.toFixed(1), vFmt: v => Number(v).toFixed(2), empty: 'No PARAMS_UPDATE yet', straight: true,
    series: [{key: 'w_risk', color: '#d95550', label: 'risk', width: 2.4}, {key: 'w_delay', color: '#3f5a55', label: 'delay', width: 2},
             {key: 'w_loss', color: '#6ec6ca', label: 'loss', width: 2}, {key: 'w_bandwidth', color: '#d4a72c', label: 'bandwidth', width: 2},
             {key: 'lam', color: '#cca8d8', label: 'lambda', width: 2, dash: '6,5'}],
  });
  const rs = s.relay_state, ra = (s.agents || {}).RELAIS, r1a = (s.agents || {}).R1;
  const rcls = !rs ? 'idle' : (rs === 'NOMINAL' ? 'ok' : (rs === 'RECOVERY' ? 'warn' : 'bad'));
  $('card-relay').innerHTML = `<h3>Relay <span class="pill ${rcls}">${esc(rs || 'no exchange yet')}</span></h3>
    <div class="cap">Bus &harr; R1 link: filtering, aggregation, timeouts</div>
    <div class="stats" style="grid-template-columns:1fr 1fr">
      <div class="stat"><div class="k">exchanges</div><div class="v">${s.relay_exchanges || 0}</div></div>
      <div class="stat"><div class="k">last R1 message</div><div class="v" style="font-size:14px">${r1a ? (r1a.age_ms / 1000).toFixed(1) + ' s ago' : '--'}</div></div>
    </div>
    <div class="note" style="margin-top:12px"><b>NOMINAL</b> R1 answers in time &bull; <b>DEGRADED</b> no answer after 2 tries, 3 slow answers or 3 missed heartbeats: L1&ndash;L6 continue alone with their defaults &bull; <b>RECOVERY</b> a probe is answered, R1 gets a summary, then back to NOMINAL.</div>`;
  const evs = (s.events || []).filter(e => e.sender === 'R1' || e.sender === 'RELAIS' || e.kind === 'PARAMS_UPDATE' ||
    (e.kind === 'EVENT' && R1_EVENTS.test(e.summary)));
  $('r1-events').innerHTML = eventRows(evs.slice(0, 30));
}

const RENDER = {overview: renderOverview, security: renderSecurity, routing: renderRouting, r1: renderR1, paths: renderPaths, events: renderEvents};

function render() {
  if (!S) return;
  renderSide(S);
  renderKpis(S);
  RENDER[tab](S);
}

function setTab(t) {
  if (!RENDER[t]) t = 'overview';
  tab = t;
  document.querySelectorAll('#nav a').forEach(a => a.classList.toggle('active', a.dataset.tab === t));
  document.querySelectorAll('.tab').forEach(el => el.classList.toggle('active', el.id === 'tab-' + t));
  $('page-title').textContent = TITLES[t][0];
  $('page-sub').textContent = TITLES[t][1];
  if (location.hash !== '#' + t) history.replaceState(null, '', '#' + t);
  render();
}

document.addEventListener('click', ev => {
  const a = ev.target.closest('[data-tab],[data-goto]');
  if (a) { setTab(a.dataset.tab || a.dataset.goto); return; }
  const chip = ev.target.closest('.chip');
  if (chip) { evFilter = chip.dataset.f; render(); }
});

async function poll() {
  try {
    const r = await fetch('/api/state');
    S = await r.json();
    render();
  } catch (err) {}
}
window.addEventListener('hashchange', () => setTab(location.hash.slice(1)));
window.addEventListener('resize', () => render());
setTab((location.hash || '#overview').slice(1));
setInterval(poll, 500);
poll();
</script>
</body>
</html>
"""


def make_handler(store: StateStore):
    class DashboardHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/api/state":
                body = json.dumps(store.snapshot(), separators=(",", ":")).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path == "/" or self.path.startswith("/index"):
                body = HTML_PAGE.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

        def log_message(self, format, *args):
            return  # quiet HTTP request logs
    return DashboardHandler


def run_dashboard(
    host: str = "0.0.0.0",
    port: int = 8080,
    sub_endpoint: Optional[str] = None,
    use_bus: bool = True,
    stop_event: Optional[threading.Event] = None,
) -> None:
    store = StateStore()
    server = ThreadingHTTPServer((host, port), make_handler(store))
    server.timeout = 0.2

    stop = {"now": False}

    def request_stop(_signum, _frame):
        stop["now"] = True

    if threading.current_thread() is threading.main_thread():
        signal.signal(signal.SIGINT, request_stop)
        signal.signal(signal.SIGTERM, request_stop)

    def _bus_loop():
        sub = bus.make_subscriber([""], sub_endpoint or bus.SUBSCRIBE_ENDPOINT)
        try:
            while not stop["now"] and (stop_event is None or not stop_event.is_set()):
                msg = bus.receive(sub, 100)
                if msg is not None:
                    store.ingest(msg)
        finally:
            sub.close()

    bus_thread = None
    if use_bus:
        bus_thread = threading.Thread(target=_bus_loop, daemon=True)
        bus_thread.start()

    print("dashboard listening on http://localhost:%d" % port, flush=True)
    try:
        while not stop["now"] and (stop_event is None or not stop_event.is_set()):
            server.handle_request()
    finally:
        stop["now"] = True
        server.server_close()
        if bus_thread is not None:
            bus_thread.join(1.0)


def main():
    parser = argparse.ArgumentParser(description="Live web topology dashboard for MPQUIC agents")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--sub", default=None, help="ZeroMQ XPUB endpoint")
    parser.add_argument("--no-bus", action="store_true")
    args = parser.parse_args()
    run_dashboard(args.host, args.port, args.sub, use_bus=not args.no_bus)


if __name__ == "__main__":
    main()
