"""Live web topology & multi-agent dashboard (no external dependencies).

Subscribes to all messages on the ZeroMQ bus and serves an interactive SVG
topology + split/risk monitor on http://0.0.0.0:8080 (or --port).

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


class StateStore:
    """Thread-safe snapshot of the latest state from all agents on the bus."""

    def __init__(self, max_events: int = 40, max_history: int = 80):
        self._lock = threading.Lock()
        self.started_ms = int(time.time() * 1000)
        self.msg_count = 0
        self.path_states: Dict[str, dict] = {}
        self.risks: Dict[str, dict] = {}
        self.admissible: Dict[str, dict] = {}
        self.last_proposal: Optional[dict] = None
        self.last_verdict: Optional[dict] = None
        self.last_exec: Optional[dict] = None
        self.last_params: Optional[dict] = None
        self.relay_state: Optional[str] = None
        self.events: Deque[dict] = deque(maxlen=max_events)
        self.history: Deque[dict] = deque(maxlen=max_history)

    def ingest(self, message: dict, now_ms: Optional[int] = None) -> None:
        now = int(time.time() * 1000) if now_ms is None else int(now_ms)
        kind = message.get("msg_type")
        payload = message.get("payload", {})

        with self._lock:
            if kind == "R1_EXCHANGE":       # journal record of the relay
                if message.get("state") != self.relay_state:
                    self.relay_state = message.get("state")
                    self.events.appendleft({"time": time.strftime("%H:%M:%S"), "kind": "RELAY",
                                            "summary": "state %s" % self.relay_state})
                return
            self.msg_count += 1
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
                pid = payload.get("path_id")
                targets = ["0", "1"] if pid is None else [str(pid)]
                for t in targets:
                    self.risks[t] = {
                        "risk": payload.get("risk"),
                        "confidence": payload.get("confidence"),
                        "severity": payload.get("severity"),
                        "decision": payload.get("decision"),
                        "timestamp": message.get("timestamp"),
                    }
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
                self.last_exec = {
                    "msg_id": message.get("msg_id"),
                    "in_reply_to": message.get("in_reply_to"),
                    "success": payload.get("success"),
                    "installed_rules": payload.get("installed_rules", []),
                    "timestamp": message.get("timestamp"),
                }
                self.events.appendleft({
                    "time": time.strftime("%H:%M:%S"),
                    "kind": "EXEC_REPORT",
                    "summary": "success=%s rules=%s" % (
                        payload.get("success"), payload.get("installed_rules", [])
                    ),
                })
            elif kind == "PARAMS_UPDATE":
                version = payload.get("params_version")
                ttl = message.get("ttl_ms")
                previous = (self.last_params or {}).get("params_version")
                self.last_params = {
                    "params_version": version,
                    "weights": payload.get("weights"),
                    "lambda": payload.get("lambda"),
                    "expiry_ms": None if ttl is None else message.get("timestamp", now) + ttl,
                    "default": (payload.get("weights") or {}) == DEFAULT_WEIGHTS,
                }
                if version != previous:      # renewals are not repeated in the log
                    self.events.appendleft({
                        "time": time.strftime("%H:%M:%S"),
                        "kind": "R1",
                        "summary": "%s params v%s, risk weight=%s, lambda=%s" % (
                            "default" if self.last_params["default"] else "adjusted", version,
                            (payload.get("weights") or {}).get("risk"), payload.get("lambda")
                        ),
                    })
            elif kind == "EVENT":
                self.events.appendleft({
                    "time": time.strftime("%H:%M:%S"),
                    "kind": "EVENT",
                    "summary": "%s (path=%s, severity=%s)" % (
                        payload.get("event"), payload.get("path_id"), payload.get("severity")
                    ),
                })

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
                "params": self._params_view(now),
                "relay_state": self.relay_state,
                "msg_count": self.msg_count,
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
    --ok: #22c55e; --warn: #f59e0b; --bad: #ef4444; --accent: #38bdf8;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); padding: 20px; }
  h1 { margin: 0 0 4px 0; font-size: 20px; }
  .sub { color: var(--muted); font-size: 13px; margin-bottom: 16px; }
  .grid { display: grid; grid-template-columns: 2fr 1fr; gap: 16px; max-width: 1200px; margin: 0 auto; }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 16px; }
  .card h2 { margin: 0 0 12px 0; font-size: 15px; color: var(--accent); text-transform: uppercase; letter-spacing: 0.04em; }
  .full { grid-column: 1 / -1; }
  .pill { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 12px; font-weight: 600; }
  .ok { background: rgba(34,197,94,0.18); color: var(--ok); }
  .warn { background: rgba(245,158,11,0.18); color: var(--warn); }
  .bad { background: rgba(239,68,68,0.18); color: var(--bad); }
  .kpi { display: grid; grid-template-columns: repeat(5, 1fr); gap: 10px; margin-bottom: 16px; }
  .kpi-box { background: rgba(15,23,42,0.55); border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px; }
  .kpi-label { font-size: 11px; color: var(--muted); text-transform: uppercase; }
  .kpi-val { font-size: 18px; font-weight: 700; margin-top: 4px; }
  .split-bar { height: 22px; border-radius: 6px; overflow: hidden; display: flex; background: #0f172a; border: 1px solid var(--border); margin: 8px 0; }
  .s0 { background: #38bdf8; color: #0f172a; font-weight: 700; font-size: 12px; display: flex; align-items: center; justify-content: center; transition: width 0.25s; }
  .s1 { background: #a855f7; color: #fff; font-weight: 700; font-size: 12px; display: flex; align-items: center; justify-content: center; transition: width 0.25s; }
  .log { max-height: 280px; overflow-y: auto; font-family: ui-monospace, monospace; font-size: 12px; }
  .log-row { padding: 5px 0; border-bottom: 1px solid rgba(51,65,85,0.5); }
  .muted { color: var(--muted); }
</style>
</head>
<body>
<div style="max-width:1200px;margin:0 auto">
  <h1>MPQUIC Risk-Aware Multi-Agent SDN Routing</h1>
  <div class="sub">Live ZeroMQ Bus View (L1 Risk &bull; L2 Path State &bull; L4 Graph &bull; L3 Scheduler &bull; L5 Verifier &bull; L6 OpenFlow &bull; R1 Coordination) &mdash; <span id="msg-count">0</span> msgs</div>

  <div class="kpi">
    <div class="kpi-box"><div class="kpi-label">Applied Split (L5 Verdict)</div><div class="kpi-val" id="kpi-split">-- / --</div></div>
    <div class="kpi-box"><div class="kpi-label">Verdict Status</div><div class="kpi-val" id="kpi-status">--</div></div>
    <div class="kpi-box"><div class="kpi-label">Path 1 Risk (L1)</div><div class="kpi-val" id="kpi-risk1">--</div></div>
    <div class="kpi-box"><div class="kpi-label">L6 OpenFlow Rules</div><div class="kpi-val" id="kpi-rules" style="font-size:14px">--</div></div>
    <div class="kpi-box"><div class="kpi-label">R1 Parameters</div><div class="kpi-val" id="kpi-params" style="font-size:14px">defaults</div></div>
  </div>

  <div class="grid">
    <div class="card">
      <h2>Live Topology &amp; Traffic Split</h2>
      <svg viewBox="0 0 760 290" width="100%" style="background:#0b1220;border-radius:8px;border:1px solid #334155">
        <!-- Path 0 links -->
        <line id="p0-l1" x1="110" y1="145" x2="380" y2="70" stroke="#22c55e" stroke-width="6" stroke-linecap="round"/>
        <line id="p0-l2" x1="380" y1="70" x2="650" y2="145" stroke="#22c55e" stroke-width="6" stroke-linecap="round"/>
        <!-- Path 1 links -->
        <line id="p1-l1" x1="110" y1="145" x2="380" y2="220" stroke="#22c55e" stroke-width="4" stroke-linecap="round"/>
        <line id="p1-l2" x1="380" y1="220" x2="650" y2="145" stroke="#22c55e" stroke-width="4" stroke-linecap="round"/>

        <!-- Nodes -->
        <circle cx="90" cy="145" r="34" fill="#1e293b" stroke="#38bdf8" stroke-width="3"/>
        <text x="90" y="142" text-anchor="middle" fill="#e2e8f0" font-size="16" font-weight="700">h1</text>
        <text x="90" y="160" text-anchor="middle" fill="#94a3b8" font-size="11">Client</text>

        <rect x="330" y="42" width="100" height="54" rx="10" fill="#1e293b" stroke="#38bdf8" stroke-width="2.5"/>
        <text x="380" y="66" text-anchor="middle" fill="#e2e8f0" font-size="15" font-weight="700">sA (Path 0)</text>
        <text id="sa-cookie" x="380" y="84" text-anchor="middle" fill="#94a3b8" font-size="11">10.0.1.0/24</text>

        <rect x="330" y="194" width="100" height="54" rx="10" fill="#1e293b" stroke="#a855f7" stroke-width="2.5"/>
        <text x="380" y="218" text-anchor="middle" fill="#e2e8f0" font-size="15" font-weight="700">sB (Path 1)</text>
        <text id="sb-cookie" x="380" y="236" text-anchor="middle" fill="#94a3b8" font-size="11">10.0.2.0/24</text>

        <circle cx="670" cy="145" r="34" fill="#1e293b" stroke="#38bdf8" stroke-width="3"/>
        <text x="670" y="142" text-anchor="middle" fill="#e2e8f0" font-size="16" font-weight="700">h2</text>
        <text x="670" y="160" text-anchor="middle" fill="#94a3b8" font-size="11">Server</text>

        <!-- Path Labels -->
        <text id="p0-label" x="380" y="26" text-anchor="middle" fill="#e2e8f0" font-size="12">Path 0: waiting...</text>
        <text id="p1-label" x="380" y="274" text-anchor="middle" fill="#e2e8f0" font-size="12">Path 1: waiting...</text>
      </svg>

      <div style="margin-top:12px">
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
      <h2>Split (%) &amp; Path 1 Risk (%) Timeline</h2>
      <svg id="chart" viewBox="0 0 1100 160" width="100%" style="background:#0b1220;border-radius:8px;border:1px solid #334155"></svg>
    </div>
  </div>
</div>

<script>
function colorFor(ps, rk, adm) {
  if (!ps || ps.available === false || !adm) return '#ef4444';
  if (rk && rk.risk >= 0.40) return '#f59e0b';
  return '#22c55e';
}
function fmtPath(pid, ps, rk, adm, act) {
  const rtt = ps && ps.rtt != null ? ps.rtt.toFixed(1) + 'ms' : '--';
  const loss = ps && ps.loss != null ? ps.loss.toFixed(1) + '%' : '--';
  const risk = rk && rk.risk != null ? rk.risk.toFixed(2) : '--';
  const cost = adm && adm.cost != null ? adm.cost.toFixed(2) : 'excluded';
  return `Path ${pid} [${act || (adm ? adm.decision : '--')}]: RTT=${rtt} Loss=${loss} Risk=${risk} Cost=${cost}`;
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
    <polyline fill="none" stroke="#ef4444" stroke-width="2" stroke-dasharray="5,3" points="${pts('r1', 100)}"/>
    <text x="${pad}" y="16" fill="#38bdf8" font-size="11">&#9632; Path 0 share (%)</text>
    <text x="${pad+140}" y="16" fill="#a855f7" font-size="11">&#9632; Path 1 share (%)</text>
    <text x="${pad+280}" y="16" fill="#ef4444" font-size="11">- - Path 1 risk (%)</text>
  `;
}
async function poll() {
  try {
    const r = await fetch('/api/state');
    const s = await r.json();
    document.getElementById('msg-count').textContent = s.msg_count;
    const v = s.last_verdict;
    const p = s.last_proposal;
    const split = (v && v.split) || (p && p.split) || {'0': 50, '1': 50};
    const s0 = split['0'] ?? 50, s1 = split['1'] ?? 50;

    document.getElementById('kpi-split').textContent = `${s0}% / ${s1}%`;
    const st = v ? v.status : 'waiting';
    const cls = st === 'approved' ? 'ok' : (st === 'corrected' ? 'warn' : 'bad');
    document.getElementById('kpi-status').innerHTML = `<span class="pill ${cls}">${st}</span>` +
      (v && v.violated_rules && v.violated_rules.length ? ` <span class="muted" style="font-size:12px">(${v.violated_rules.join(', ')})</span>` : '');

    const rk0 = s.risks['0'], rk1 = s.risks['1'];
    const r1v = rk1 && rk1.risk != null ? rk1.risk.toFixed(2) + ' (' + rk1.severity + ')' : '--';
    document.getElementById('kpi-risk1').textContent = r1v;

    const ex = s.last_exec;
    document.getElementById('kpi-rules').textContent = ex ? `${ex.installed_rules.join(', ') || 'none'} (ok=${ex.success})` : '--';

    const pm = s.params;
    const relay = s.relay_state ? ` <span class="muted" style="font-size:11px">relay ${s.relay_state}</span>` : '';
    if (!pm) document.getElementById('kpi-params').innerHTML = 'defaults' + relay;
    if (pm) {
      const pill = pm.mode === 'adjusted' ? 'warn' : 'ok';
      const label = pm.mode === 'expired' ? 'defaults (expired)' : pm.mode;
      const w = pm.mode === 'expired' || !pm.weights ? '' : ` risk weight ${pm.weights.risk}`;
      document.getElementById('kpi-params').innerHTML =
        `<span class="pill ${pill}">${label}</span> v${pm.params_version}${w}` + relay;
    }

    const ps0 = s.path_states['0'], ps1 = s.path_states['1'];
    const adm0 = s.admissible['0'], adm1 = s.admissible['1'];
    const c0 = colorFor(ps0, rk0, adm0), c1 = colorFor(ps1, rk1, adm1);
    ['p0-l1', 'p0-l2'].forEach(id => { const el = document.getElementById(id); el.setAttribute('stroke', c0); el.setAttribute('stroke-width', Math.max(2, s0 / 10)); });
    ['p1-l1', 'p1-l2'].forEach(id => { const el = document.getElementById(id); el.setAttribute('stroke', c1); el.setAttribute('stroke-width', Math.max(2, s1 / 10)); });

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

    const logEl = document.getElementById('events-log');
    if (s.events && s.events.length) {
      logEl.innerHTML = s.events.map(e => `<div class="log-row"><span class="muted">${e.time}</span> <b>${e.kind}</b> ${e.summary}</div>`).join('');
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
