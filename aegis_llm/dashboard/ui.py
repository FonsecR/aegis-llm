"""Self-contained live Web SecOps Dashboard for AegisLLM (/dashboard)."""

from __future__ import annotations

DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AegisLLM — Live AI Security Gateway</title>
<style>
  :root {
    --bg:#070a11; --panel:#0f1523; --line:#1f2a40; --text:#e2e8f0; --muted:#94a3b8;
    --mono:"JetBrains Mono","Fira Code",Consolas,monospace; --sans:"Inter","Segoe UI",system-ui,sans-serif;
  }
  * { box-sizing:border-box; }
  body { margin:0; background:var(--bg); color:var(--text); font:14px/1.5 var(--sans); padding:24px 28px; }
  .top { display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; margin-bottom:20px; }
  h1 { margin:0; font-size:22px; color:#fff; display:flex; align-items:center; gap:10px; }
  .pill { font:600 11px var(--mono); padding:4px 9px; border-radius:4px; text-transform:uppercase; }
  .live { background:rgba(16,185,129,.18); color:#34d399; border:1px solid rgba(16,185,129,.4); }
  .kpis { display:grid; grid-template-columns:repeat(auto-fit,minmax(170px,1fr)); gap:14px; margin-bottom:22px; }
  .kpi { background:var(--panel); border:1px solid var(--line); border-radius:10px; padding:16px 18px; }
  .kpi small { display:block; font:600 11px var(--mono); color:var(--muted); text-transform:uppercase; letter-spacing:.08em; }
  .kpi strong { font:700 28px var(--mono); color:#fff; }
  .card { background:var(--panel); border:1px solid var(--line); border-radius:12px; padding:16px; overflow-x:auto; }
  table { width:100%; border-collapse:collapse; font-size:13px; }
  th { text-align:left; font:600 11px var(--mono); color:var(--muted); text-transform:uppercase; padding:10px 12px; border-bottom:1px solid var(--line); }
  td { padding:10px 12px; border-bottom:1px solid var(--line); font-family:var(--mono); font-size:12px; }
  tr:last-child td { border-bottom:0; }
  .ALLOW { background:rgba(16,185,129,.16); color:#34d399; }
  .REDACTED { background:rgba(245,158,11,.18); color:#fbbf24; }
  .BLOCKED { background:rgba(255,46,99,.2); color:#ff4d79; }
  .AUDIT { background:rgba(56,189,248,.18); color:#38bdf8; }
</style>
</head>
<body>
<div class="top">
  <h1>🛡️ AegisLLM <span class="pill live">AI Security Gateway · Live</span></h1>
  <span style="font:12px var(--mono); color:#94a3b8" id="meta">Updating...</span>
</div>
<div class="kpis" id="kpis"></div>
<div class="card">
  <table>
    <thead><tr><th>Time</th><th>Trace</th><th>Dir</th><th>Decision</th><th>Risk</th><th>Rules</th><th>Latency</th><th>Sanitized Preview</th></tr></thead>
    <tbody id="rows"></tbody>
  </table>
</div>
<script>
function esc(s){return String(s||"").replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));}
async function refresh(){
  const [mRes, tRes] = await Promise.all([fetch("/admin/metrics"), fetch("/admin/telemetry?limit=30")]);
  const m = await mRes.json(), evs = await tRes.json();
  document.getElementById("meta").textContent = `Circuit Breaker: ${m.circuit_breaker} · Policy: ${m.policy}`;
  document.getElementById("kpis").innerHTML = `
    <div class="kpi"><small>Total Requests</small><strong>${m.total_requests}</strong></div>
    <div class="kpi"><small>Allowed</small><strong style="color:#34d399">${m.allowed}</strong></div>
    <div class="kpi"><small>Redacted (DLP)</small><strong style="color:#fbbf24">${m.redacted}</strong></div>
    <div class="kpi"><small>Blocked (403)</small><strong style="color:#ff4d79">${m.blocked}</strong></div>
    <div class="kpi"><small>Avg Guard Latency</small><strong style="color:#38bdf8">${m.avg_guardrail_latency_ms}ms</strong></div>
  `;
  document.getElementById("rows").innerHTML = evs.map(e => `
    <tr>
      <td style="color:#94a3b8">${esc(e.timestamp.slice(11,19))}</td>
      <td>${esc(e.trace_id)}</td>
      <td>${esc(e.direction)}</td>
      <td><span class="pill ${esc(e.decision)}">${esc(e.decision)}</span></td>
      <td>${e.risk_score}</td>
      <td style="color:#c084fc">${esc((e.triggered_rules||[]).join(", ") || "—")}</td>
      <td>${e.latency_ms}ms</td>
      <td style="color:#cbd5e1;max-width:340px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(e.payload_sanitized)}</td>
    </tr>
  `).join("");
}
refresh();
setInterval(refresh, 1500);
</script>
</body>
</html>
"""
