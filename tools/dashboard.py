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

    def __init__(self, max_events: int = 40, max_history: int = 80, max_l1_history: int = 240):
        self._lock = threading.Lock()
        self.started_ms = int(time.time() * 1000)
        self.msg_count = 0
        self.path_states: Dict[str, dict] = {}
        self.risks: Dict[str, dict] = {}
        self.admissible: Dict[str, dict] = {}
        self.last_proposal: Optional[dict] = None
        self.last_verdict: Optional[dict] = None
        self.last_exec: Optional[dict] = None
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
                self.history.append({
                    "t_s": round((now - self.started_ms) / 1000.0, 1),
                    "s0": split.get("0", 50),
                    "s1": split.get("1", 50),
                    "r0": r0,
                    "r1": r1,
                    "status": payload.get("status"),
                })
                if payload.get("status") != "approved":
                    self.events.appendleft({
                        "time": time.strftime("%H:%M:%S"),
                        "kind": "VERDICT",
                        "summary": "%s -> %s (violated: %s)" % (
                            payload.get("status"),
                            split,
                            ", ".join(payload.get("violated_rules", [])) or "none",
                        ),
                    })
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
                    self.events.appendleft({
                        "time": time.strftime("%H:%M:%S"),
                        "kind": "EXEC_REPORT",
                        "summary": "success=%s rules=%s" % (
                            payload.get("success"), payload.get("installed_rules", [])
                        ),
                    })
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
                self.events.appendleft({
                    "time": time.strftime("%H:%M:%S"),
                    "kind": "EVENT",
                    "sender": message.get("sender"),
                    "summary": summary,
                })

    def snapshot(self, now_ms: Optional[int] = None) -> Dict[str, Any]:
        now = int(time.time() * 1000) if now_ms is None else int(now_ms)
        with self._lock:
            return {
                "now_ms": now,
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
            }


HTML_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>MPQUIC Multi-Agent SDN Routing</title>
<style>
  :root {
    --bg: #0f172a; --card: #1e293b; --border: #334155;
    --text: #e2e8f0; --muted: #94a3b8;
    --ok: #22c55e; --warn: #f59e0b; --orange: #fb923c; --bad: #ef4444; --accent: #38bdf8;
    --p0: #38bdf8; --p1: #a855f7;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); padding: 20px; }
  h1 { margin: 0 0 4px 0; font-size: 20px; }
  .sub { color: var(--muted); font-size: 13px; margin-bottom: 10px; }
  .wrap { max-width: 1200px; margin: 0 auto; }
  .grid { display: grid; grid-template-columns: 2fr 1fr; gap: 16px; }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 16px; }
  .card h2 { margin: 0 0 12px 0; font-size: 15px; color: var(--accent); text-transform: uppercase; letter-spacing: 0.04em; display: flex; justify-content: space-between; align-items: center; gap: 8px; }
  .full { grid-column: 1 / -1; }
  .pill { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 12px; font-weight: 600; white-space: nowrap; }
  .ok { background: rgba(34,197,94,0.18); color: var(--ok); }
  .warn { background: rgba(245,158,11,0.18); color: var(--warn); }
  .orange { background: rgba(251,146,60,0.18); color: var(--orange); }
  .bad { background: rgba(239,68,68,0.18); color: var(--bad); }
  .info { background: rgba(56,189,248,0.16); color: var(--accent); }
  .idle { background: rgba(148,163,184,0.14); color: var(--muted); }
  .topbar { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; margin-bottom: 16px; }
  .agents { display: flex; gap: 6px; flex-wrap: wrap; }
  .agent { display: inline-flex; align-items: center; gap: 6px; padding: 3px 9px; border: 1px solid var(--border); border-radius: 999px; font-size: 12px; background: rgba(15,23,42,0.55); }
  .dot { width: 8px; height: 8px; border-radius: 50%; background: #475569; }
  .dot.live { background: var(--ok); box-shadow: 0 0 6px var(--ok); }
  .dot.stale { background: var(--warn); }
  .kpi { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin-bottom: 16px; }
  .kpi-box { background: rgba(15,23,42,0.55); border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px; }
  .kpi-label { font-size: 11px; color: var(--muted); text-transform: uppercase; }
  .kpi-val { font-size: 18px; font-weight: 700; margin-top: 4px; }
  .split-bar { height: 22px; border-radius: 6px; overflow: hidden; display: flex; background: #0f172a; border: 1px solid var(--border); margin: 8px 0; }
  .s0 { background: var(--p0); color: #0f172a; font-weight: 700; font-size: 12px; display: flex; align-items: center; justify-content: center; transition: width 0.25s; }
  .s1 { background: var(--p1); color: #fff; font-weight: 700; font-size: 12px; display: flex; align-items: center; justify-content: center; transition: width 0.25s; }
  .log { max-height: 300px; overflow-y: auto; font-family: ui-monospace, monospace; font-size: 12px; }
  .log-row { padding: 5px 0; border-bottom: 1px solid rgba(51,65,85,0.5); }
  .muted { color: var(--muted); }
  .l1-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 14px; }
  .l1-path { background: rgba(15,23,42,0.55); border: 1px solid var(--border); border-radius: 8px; padding: 12px; }
  .l1-path h3 { margin: 0 0 10px 0; font-size: 14px; display: flex; justify-content: space-between; align-items: center; }
  .gauge { position: relative; height: 16px; border-radius: 5px; background: #0b1220; border: 1px solid var(--border); overflow: hidden; }
  .gauge-fill { height: 100%; width: 0%; transition: width 0.3s, background 0.3s; }
  .gauge-mark { position: absolute; top: 0; bottom: 0; width: 1px; background: rgba(226,232,240,0.45); }
  .gauge-scale { position: relative; height: 14px; font-size: 10px; color: var(--muted); }
  .gauge-scale span { position: absolute; transform: translateX(-50%); }
  .kv { display: grid; grid-template-columns: repeat(3, 1fr); gap: 8px; margin-top: 10px; }
  .kv div { font-size: 12px; }
  .kv b { display: block; font-size: 15px; margin-top: 2px; }
  .det { margin-top: 12px; font-size: 12px; display: flex; gap: 14px; flex-wrap: wrap; align-items: center; }
  .note { font-size: 12px; color: var(--muted); margin-top: 10px; }
</style>
</head>
<body>
<div class="wrap">
  <h1>MPQUIC Risk-Aware Multi-Agent SDN Routing</h1>
  <div class="sub">Live ZeroMQ bus view &mdash; L1 Security &bull; L2 Path State &bull; L4 Graph &bull; L3 Scheduler &bull; L5 Verifier &bull; L6 OpenFlow &mdash; <span id="msg-count">0</span> msgs</div>

  <div class="topbar">
    <span id="l1-mode" class="pill idle">L1: waiting...</span>
    <div id="agents" class="agents"></div>
  </div>

  <div class="kpi">
    <div class="kpi-box"><div class="kpi-label">Applied Split (L5 Verdict)</div><div class="kpi-val" id="kpi-split">-- / --</div></div>
    <div class="kpi-box"><div class="kpi-label">Verdict Status</div><div class="kpi-val" id="kpi-status">--</div></div>
    <div class="kpi-box"><div class="kpi-label">Highest Path Risk (L1)</div><div class="kpi-val" id="kpi-risk">--</div></div>
    <div class="kpi-box"><div class="kpi-label">L6 OpenFlow Rules</div><div class="kpi-val" id="kpi-rules" style="font-size:14px">--</div></div>
  </div>

  <div class="grid">
    <div class="card">
      <h2>Live Topology &amp; Traffic Split</h2>
      <svg viewBox="0 0 760 290" width="100%" style="background:#0b1220;border-radius:8px;border:1px solid #334155">
        <line id="p0-l1" x1="110" y1="145" x2="380" y2="70" stroke="#22c55e" stroke-width="6" stroke-linecap="round"/>
        <line id="p0-l2" x1="380" y1="70" x2="650" y2="145" stroke="#22c55e" stroke-width="6" stroke-linecap="round"/>
        <line id="p1-l1" x1="110" y1="145" x2="380" y2="220" stroke="#22c55e" stroke-width="4" stroke-linecap="round"/>
        <line id="p1-l2" x1="380" y1="220" x2="650" y2="145" stroke="#22c55e" stroke-width="4" stroke-linecap="round"/>

        <circle cx="90" cy="145" r="34" fill="#1e293b" stroke="#38bdf8" stroke-width="3"/>
        <text x="90" y="142" text-anchor="middle" fill="#e2e8f0" font-size="16" font-weight="700">h1</text>
        <text x="90" y="160" text-anchor="middle" fill="#94a3b8" font-size="11">Client</text>

        <rect x="330" y="42" width="100" height="54" rx="10" fill="#1e293b" stroke="#38bdf8" stroke-width="2.5"/>
        <text x="380" y="66" text-anchor="middle" fill="#e2e8f0" font-size="15" font-weight="700">sA (Path 0)</text>
        <text id="sa-cookie" x="380" y="84" text-anchor="middle" fill="#94a3b8" font-size="11">10.0.1.0/24</text>
        <text id="p0-alert" x="445" y="62" fill="#ef4444" font-size="12" font-weight="700"></text>

        <rect x="330" y="194" width="100" height="54" rx="10" fill="#1e293b" stroke="#a855f7" stroke-width="2.5"/>
        <text x="380" y="218" text-anchor="middle" fill="#e2e8f0" font-size="15" font-weight="700">sB (Path 1)</text>
        <text id="sb-cookie" x="380" y="236" text-anchor="middle" fill="#94a3b8" font-size="11">10.0.2.0/24</text>
        <text id="p1-alert" x="445" y="214" fill="#ef4444" font-size="12" font-weight="700"></text>

        <circle cx="670" cy="145" r="34" fill="#1e293b" stroke="#38bdf8" stroke-width="3"/>
        <text x="670" y="142" text-anchor="middle" fill="#e2e8f0" font-size="16" font-weight="700">h2</text>
        <text x="670" y="160" text-anchor="middle" fill="#94a3b8" font-size="11">Server</text>

        <text id="p0-label" x="380" y="26" text-anchor="middle" fill="#e2e8f0" font-size="12">Path 0: waiting...</text>
        <text id="p1-label" x="380" y="274" text-anchor="middle" fill="#e2e8f0" font-size="12">Path 1: waiting...</text>
      </svg>
      <div class="note">Link colour = L1 level (green keep &bull; amber degrade &bull; orange standby &bull; red abandon, unavailable or excluded by L4). Width = applied share.</div>

      <div style="margin-top:10px">
        <div style="display:flex;justify-content:space-between;font-size:12px">
          <span>Traffic Split Share</span>
          <span id="proposal-note" class="muted">Proposed: --</span>
        </div>
        <div class="split-bar">
          <div id="bar-0" class="s0" style="width:50%">Path 0: 50%</div>
          <div id="bar-1" class="s1" style="width:50%">Path 1: 50%</div>
        </div>
      </div>
    </div>

    <div class="card">
      <h2>Events &amp; Verdicts</h2>
      <div id="events-log" class="log"><div class="muted">Waiting for messages...</div></div>
    </div>

    <div class="card full">
      <h2><span>L1 Security Agent &mdash; risk per path</span><span id="l1-events" class="muted" style="font-size:12px;text-transform:none"></span></h2>
      <div class="l1-grid">
        <div class="l1-path" id="l1-p0"></div>
        <div class="l1-path" id="l1-p1"></div>
      </div>
      <div id="l1-note" class="note"></div>
    </div>

    <div class="card full">
      <h2>L1 Risk Timeline <span class="muted" style="font-size:12px;text-transform:none">shaded = ground-truth attack (top: path 0, bottom: path 1; replayed data only)</span></h2>
      <svg id="risk-chart" viewBox="0 0 1100 180" width="100%" style="background:#0b1220;border-radius:8px;border:1px solid #334155"></svg>
    </div>

    <div class="card full">
      <h2>Applied Split (%) Timeline</h2>
      <svg id="chart" viewBox="0 0 1100 160" width="100%" style="background:#0b1220;border-radius:8px;border:1px solid #334155"></svg>
    </div>
  </div>
</div>

<script>
const LEVEL_COLOR = {keep: '#22c55e', degrade: '#f59e0b', standby: '#fb923c', abandon: '#ef4444'};
const LEVEL_CLASS = {keep: 'ok', degrade: 'warn', standby: 'orange', abandon: 'bad'};
const SEV_CLASS = {low: 'ok', medium: 'warn', high: 'bad'};
const MODE_TEXT = {
  replay: ['ok', 'L1: REAL model · replay of merged.csv test flows'],
  dataset: ['ok', 'L1: REAL model · replay of flows recorded in the Mininet lab'],
  lab: ['ok', 'L1: REAL model · live capture on sA-eth2 / sB-eth2'],
  real: ['ok', 'L1: REAL model'],
  fake: ['warn', 'L1: SCRIPTED (tools/fake_inputs.py, no model)'],
};
const fmt = (v, d) => (v == null ? '--' : Number(v).toFixed(d));
const esc = (t) => String(t).replace(/[&<>]/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;'}[c]));

function levelOf(rk) {
  if (!rk) return null;
  if (rk.level) return rk.level;
  // scripted L1 sends no level: derive it from the decision
  return rk.decision === 'remove' ? 'abandon' : (rk.decision === 'degrade' ? 'standby' : 'keep');
}
function colorFor(ps, rk, adm) {
  if (!ps || ps.available === false || !adm) return '#ef4444';
  const lv = levelOf(rk);
  return lv ? LEVEL_COLOR[lv] : '#22c55e';
}
function fmtPath(pid, ps, rk, adm, act) {
  const rtt = ps && ps.rtt != null ? ps.rtt.toFixed(1) + 'ms' : '--';
  const loss = ps && ps.loss != null ? ps.loss.toFixed(1) + '%' : '--';
  const risk = rk && rk.risk != null ? rk.risk.toFixed(2) : '--';
  const cost = adm && adm.cost != null ? adm.cost.toFixed(2) : 'excluded';
  return `Path ${pid} [${act || (adm ? adm.decision : '--')}]: RTT=${rtt} Loss=${loss} Risk=${risk} Cost=${cost}`;
}

function renderAgents(agents) {
  const names = ['L1', 'L2', 'L3', 'L4', 'L5', 'L6', 'R1'];
  document.getElementById('agents').innerHTML = names.map(n => {
    const a = agents[n];
    let cls = '', tip = 'no message yet';
    if (a) {
      cls = a.age_ms < 3000 ? 'live' : 'stale';
      tip = `${a.count} msgs, last ${a.last_type} ${(a.age_ms / 1000).toFixed(1)} s ago`;
    }
    return `<span class="agent" title="${tip}"><span class="dot ${cls}"></span>${n}</span>`;
  }).join('');
}

function renderL1Path(pid, rk, conf) {
  const el = document.getElementById('l1-p' + pid);
  if (!rk) { el.innerHTML = `<h3>Path ${pid}</h3><div class="muted">No RISK from L1 yet.</div>`; return; }
  const lv = levelOf(rk);
  const risk = rk.risk || 0;
  const marks = [0.15, 0.30, 0.40, 0.60, 0.80];
  const truth = rk.ground_truth;
  const truthPill = truth == null ? '' :
    `<span class="pill ${truth === 'benign' ? 'ok' : 'bad'}">truth: ${esc(truth)}</span>`;
  const fam = rk.attack_family;
  const famPill = fam == null ? '<span class="muted">--</span>' :
    `<span class="pill ${fam === 'benign' ? 'ok' : 'bad'}">${esc(fam)}</span>`;
  let det = '';
  if (conf) {
    const tp = conf.tp, fp = conf.fp, fn = conf.fn, tn = conf.tn;
    const prec = tp + fp ? (100 * tp / (tp + fp)).toFixed(0) + '%' : '--';
    const rec = tp + fn ? (100 * tp / (tp + fn)).toFixed(0) + '%' : '--';
    const fpr = fp + tn ? (100 * fp / (fp + tn)).toFixed(0) + '%' : '--';
    det = `<div class="det"><span class="muted">Alarm vs truth (per tick):</span>
      <span>TP <b>${tp}</b></span><span>FP <b style="color:${fp ? '#ef4444' : 'inherit'}">${fp}</b></span>
      <span>FN <b style="color:${fn ? '#f59e0b' : 'inherit'}">${fn}</b></span><span>TN <b>${tn}</b></span>
      <span class="muted">precision ${prec} &bull; recall ${rec} &bull; false-alarm rate ${fpr}</span></div>`;
  }
  el.innerHTML = `
    <h3><span style="color:${pid === 0 ? '#38bdf8' : '#a855f7'}">Path ${pid} ${pid === 0 ? '(sA)' : '(sB)'}</span>
      <span>${truthPill} <span class="pill ${LEVEL_CLASS[lv] || 'idle'}">${esc(lv || '--')}</span></span></h3>
    <div class="gauge"><div class="gauge-fill" style="width:${(risk * 100).toFixed(1)}%;background:${LEVEL_COLOR[lv] || '#38bdf8'}"></div>
      ${marks.map(m => `<div class="gauge-mark" style="left:${m * 100}%"></div>`).join('')}</div>
    <div class="gauge-scale">${[0, 0.3, 0.6, 0.8, 1].map(m => `<span style="left:${Math.min(97, Math.max(3, m * 100))}%">${m}</span>`).join('')}</div>
    <div class="kv">
      <div class="muted">Risk R(t)<b style="color:var(--text)">${fmt(rk.risk, 3)}</b></div>
      <div class="muted">p_attack (window)<b style="color:var(--text)">${fmt(rk.p_attack, 2)}</b></div>
      <div class="muted">Confidence<b style="color:var(--text)">${fmt(rk.confidence, 2)}</b></div>
      <div class="muted">Severity<b><span class="pill ${SEV_CLASS[rk.severity] || 'idle'}">${esc(rk.severity || '--')}</span></b></div>
      <div class="muted">Decision &rarr; L3/L4<b style="color:var(--text)">${esc(rk.decision || '--')}</b></div>
      <div class="muted">Attack family<b>${famPill}</b></div>
      <div class="muted">Flows scored<b style="color:var(--text)">${rk.flows == null ? '--' : rk.flows}</b></div>
      <div class="muted">Single-packet flows<b style="color:var(--text)">${rk.single_flows == null ? '--' : rk.single_flows}</b></div>
      <div class="muted">Last RISK<b style="color:var(--text);font-size:13px">${rk.timestamp ? new Date(rk.timestamp).toLocaleTimeString() : '--'}</b></div>
    </div>${det}`;
}

function drawRiskChart(hist) {
  const svg = document.getElementById('risk-chart');
  if (!hist || hist.length < 2) { svg.innerHTML = '<text x="20" y="95" fill="#94a3b8" font-size="13">Waiting for L1 RISK messages...</text>'; return; }
  const W = 1100, H = 180, padL = 34, padR = 12, padT = 24, padB = 18;
  const n = hist.length;
  const x = i => padL + (i / Math.max(1, n - 1)) * (W - padL - padR);
  const y = v => H - padB - Math.min(1, Math.max(0, v || 0)) * (H - padT - padB);
  const line = key => hist.map((d, i) => `${x(i).toFixed(1)},${y(d[key]).toFixed(1)}`).join(' ');
  let bands = '';
  const bw = (W - padL - padR) / Math.max(1, n - 1);
  hist.forEach((d, i) => {
    if (d.atk0) bands += `<rect x="${(x(i) - bw / 2).toFixed(1)}" y="${y(1) - 0}" width="${bw.toFixed(1)}" height="${((H - padT - padB) / 2).toFixed(1)}" fill="rgba(56,189,248,0.16)"/>`;
    if (d.atk1) bands += `<rect x="${(x(i) - bw / 2).toFixed(1)}" y="${((y(1) + y(0)) / 2).toFixed(1)}" width="${bw.toFixed(1)}" height="${((H - padT - padB) / 2).toFixed(1)}" fill="rgba(239,68,68,0.18)"/>`;
  });
  const thr = [[0.30, '#f59e0b', 'degrade'], [0.60, '#fb923c', 'standby'], [0.80, '#ef4444', 'abandon']]
    .map(([v, c, t]) => `<line x1="${padL}" y1="${y(v)}" x2="${W - padR}" y2="${y(v)}" stroke="${c}" stroke-dasharray="3,4" stroke-opacity="0.6"/>
      <text x="${W - padR - 4}" y="${y(v) - 3}" text-anchor="end" fill="${c}" font-size="10">${t} ${v}</text>`).join('');
  svg.innerHTML = `${bands}
    <line x1="${padL}" y1="${y(0)}" x2="${W - padR}" y2="${y(0)}" stroke="#334155"/>
    <text x="${padL - 6}" y="${y(0) + 4}" text-anchor="end" fill="#94a3b8" font-size="10">0</text>
    <text x="${padL - 6}" y="${y(1) + 4}" text-anchor="end" fill="#94a3b8" font-size="10">1</text>
    ${thr}
    <polyline fill="none" stroke="#38bdf8" stroke-width="2.2" points="${line('r0')}"/>
    <polyline fill="none" stroke="#a855f7" stroke-width="2.2" points="${line('r1')}"/>
    <polyline fill="none" stroke="#a855f7" stroke-width="1" stroke-opacity="0.45" points="${line('p1')}"/>
    <text x="${padL}" y="15" fill="#38bdf8" font-size="11">&#9632; Path 0 risk</text>
    <text x="${padL + 110}" y="15" fill="#a855f7" font-size="11">&#9632; Path 1 risk</text>
    <text x="${padL + 220}" y="15" fill="#a855f7" fill-opacity="0.6" font-size="11">&#8212; Path 1 p_attack</text>
    <text x="${padL + 360}" y="15" fill="#94a3b8" font-size="11">last ${(hist[n - 1].t_s - hist[0].t_s).toFixed(0)} s</text>`;
}

function drawChart(hist) {
  const svg = document.getElementById('chart');
  if (!hist || hist.length < 2) { svg.innerHTML = '<text x="20" y="85" fill="#94a3b8" font-size="13">Collecting timeline...</text>'; return; }
  const W = 1100, H = 160, pad = 25;
  const pts = (key, scale) => hist.map((d, i) => {
    const x = pad + (i / Math.max(1, hist.length - 1)) * (W - 2 * pad);
    const y = H - pad - (Math.min(100, Math.max(0, (d[key] || 0) * scale)) / 100) * (H - 2 * pad);
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  }).join(' ');
  svg.innerHTML = `
    <line x1="${pad}" y1="${H-pad}" x2="${W-pad}" y2="${H-pad}" stroke="#334155"/>
    <line x1="${pad}" y1="${pad}" x2="${W-pad}" y2="${pad}" stroke="#334155" stroke-dasharray="4"/>
    <polyline fill="none" stroke="#38bdf8" stroke-width="2.5" points="${pts('s0', 1)}"/>
    <polyline fill="none" stroke="#a855f7" stroke-width="2.5" points="${pts('s1', 1)}"/>
    <polyline fill="none" stroke="#38bdf8" stroke-width="1.5" stroke-dasharray="5,3" stroke-opacity="0.7" points="${pts('r0', 100)}"/>
    <polyline fill="none" stroke="#ef4444" stroke-width="2" stroke-dasharray="5,3" points="${pts('r1', 100)}"/>
    <text x="${pad}" y="16" fill="#38bdf8" font-size="11">&#9632; Path 0 share (%)</text>
    <text x="${pad+140}" y="16" fill="#a855f7" font-size="11">&#9632; Path 1 share (%)</text>
    <text x="${pad+280}" y="16" fill="#38bdf8" font-size="11">- - Path 0 risk (%)</text>
    <text x="${pad+400}" y="16" fill="#ef4444" font-size="11">- - Path 1 risk (%)</text>
  `;
}

async function poll() {
  try {
    const r = await fetch('/api/state');
    const s = await r.json();
    document.getElementById('msg-count').textContent = s.msg_count;
    renderAgents(s.agents || {});

    const l1 = s.l1 || {};
    const modeEl = document.getElementById('l1-mode');
    const l1Agent = (s.agents || {})['L1'];
    if (l1.mode && MODE_TEXT[l1.mode]) {
      const [cls, txt] = MODE_TEXT[l1.mode];
      const stale = l1Agent && l1Agent.age_ms > 3000;
      modeEl.className = 'pill ' + (stale ? 'bad' : cls);
      modeEl.textContent = txt + (stale ? ' · SILENT ' + (l1Agent.age_ms / 1000).toFixed(0) + ' s' : '');
    } else {
      modeEl.className = 'pill idle';
      modeEl.textContent = 'L1: waiting for RISK (model loading?)';
    }

    const v = s.last_verdict;
    const p = s.last_proposal;
    const split = (v && v.split) || (p && p.split) || {'0': 50, '1': 50};
    const s0 = split['0'] ?? 50, s1 = split['1'] ?? 50;

    document.getElementById('kpi-split').textContent = `${s0}% / ${s1}%`;
    const st = v ? v.status : 'waiting';
    const cls = st === 'approved' ? 'ok' : (st === 'corrected' ? 'warn' : (v ? 'bad' : 'idle'));
    document.getElementById('kpi-status').innerHTML = `<span class="pill ${cls}">${st}</span>` +
      (v && v.violated_rules && v.violated_rules.length ? ` <span class="muted" style="font-size:12px">(${v.violated_rules.join(', ')})</span>` : '');

    const rk0 = s.risks['0'], rk1 = s.risks['1'];
    const cand = [[0, rk0], [1, rk1]].filter(([, rk]) => rk && rk.risk != null);
    if (cand.length) {
      const [pid, rk] = cand.reduce((a, b) => (b[1].risk > a[1].risk ? b : a));
      document.getElementById('kpi-risk').innerHTML =
        `${rk.risk.toFixed(2)} <span class="pill ${SEV_CLASS[rk.severity] || 'idle'}" style="font-size:11px">P${pid} ${rk.severity || ''}</span>`;
    } else {
      document.getElementById('kpi-risk').textContent = '--';
    }

    const ex = s.last_exec;
    document.getElementById('kpi-rules').textContent = ex ? `${ex.installed_rules.join(', ') || 'none'} (ok=${ex.success})` : '--';

    const ps0 = s.path_states['0'], ps1 = s.path_states['1'];
    const adm0 = s.admissible['0'], adm1 = s.admissible['1'];
    const c0 = colorFor(ps0, rk0, adm0), c1 = colorFor(ps1, rk1, adm1);
    ['p0-l1', 'p0-l2'].forEach(id => { const el = document.getElementById(id); el.setAttribute('stroke', c0); el.setAttribute('stroke-width', Math.max(2, s0 / 10)); el.setAttribute('stroke-dasharray', adm0 ? '' : '8,6'); });
    ['p1-l1', 'p1-l2'].forEach(id => { const el = document.getElementById(id); el.setAttribute('stroke', c1); el.setAttribute('stroke-width', Math.max(2, s1 / 10)); el.setAttribute('stroke-dasharray', adm1 ? '' : '8,6'); });
    [[0, rk0], [1, rk1]].forEach(([pid, rk]) => {
      const fam = rk && rk.attack_family;
      const alert = rk && ((fam && fam !== 'benign') || rk.severity === 'high');
      document.getElementById(`p${pid}-alert`).textContent = alert ? '⚠ ' + (fam && fam !== 'benign' ? fam : 'risk high') : '';
    });

    const acts = (p && p.actions) || {};
    document.getElementById('p0-label').textContent = fmtPath(0, ps0, rk0, adm0, acts['0']);
    document.getElementById('p1-label').textContent = fmtPath(1, ps1, rk1, adm1, acts['1']);
    document.getElementById('bar-0').style.width = s0 + '%'; document.getElementById('bar-0').textContent = `Path 0: ${s0}%`;
    document.getElementById('bar-1').style.width = s1 + '%'; document.getElementById('bar-1').textContent = `Path 1: ${s1}%`;
    document.getElementById('proposal-note').textContent = p ? `Proposed by L3: ${p.split['0']}/${p.split['1']}` : 'Proposed: --';

    if (ex && ex.installed_rules) {
      const sa = ex.installed_rules.find(x => x.startsWith('sA-')) || 'no L6 rule';
      const sb = ex.installed_rules.find(x => x.startsWith('sB-')) || 'no L6 rule';
      document.getElementById('sa-cookie').textContent = sa;
      document.getElementById('sb-cookie').textContent = sb;
    }

    const conf = l1.confusion || {};
    renderL1Path(0, rk0, conf['0']);
    renderL1Path(1, rk1, conf['1']);
    document.getElementById('l1-events').textContent = `EVENT risk_high sent: ${l1.risk_high_events || 0}`;
    const note = {
      replay: 'Replay: benign test flows of merged.csv on both paths; UDP flood on the attacked path from 15 s to 30 s and a 1 s burst at 45 s (false-positive test), every 60 s.',
      dataset: 'Dataset replay: flows recorded in the Mininet lab (build_dataset.py) are scored by the trained model in their real time order. The truth comes from the run manifest.',
      lab: 'Live capture: L1 scores the flows seen on the switch port facing h2 of each path (no ground truth).',
      fake: 'Scripted L1: fixed RISK values (low, then high on path 1, then low). Start run_demo with --l1 replay|dataset|lab to use the trained model.',
    }[l1.mode] || '';
    document.getElementById('l1-note').textContent = note;
    drawRiskChart(l1.history);

    const logEl = document.getElementById('events-log');
    if (s.events && s.events.length) {
      logEl.innerHTML = s.events.map(e => `<div class="log-row"><span class="muted">${e.time}</span> <b>${e.kind}</b>${e.sender ? ' <span class="muted">' + esc(e.sender) + '</span>' : ''} ${esc(e.summary)}</div>`).join('');
    }
    drawChart(s.history);
  } catch (err) {}
}
setInterval(poll, 350);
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
