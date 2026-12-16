from __future__ import annotations

DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Exposure — Operations Dashboard</title>
<link rel="icon" href="data:,">
<style>
  :root {
    --bg: #0f172a;
    --surface: #1e293b;
    --surface-alt: #162032;
    --border: #334155;
    --text: #f1f5f9;
    --muted: #94a3b8;
    --accent: #38bdf8;
    --accent-hover: #0ea5e9;
    --danger: #f87171;
    --danger-bg: #450a0a;
    --warn: #fbbf24;
    --ok: #34d399;
    --accepted: #a78bfa;
  }
  [hidden] { display: none !important; }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.5;
  }
  .container {
    max-width: 1180px;
    margin: 0 auto;
    padding: 24px 20px 48px;
  }
  header {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
    margin-bottom: 24px;
    padding-bottom: 16px;
    border-bottom: 1px solid var(--border);
  }
  h1 {
    margin: 0;
    font-size: 1.4rem;
    font-weight: 600;
    letter-spacing: -0.01em;
  }
  .auth-bar {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 10px;
  }
  input[type="text"], input[type="number"], select {
    background: var(--surface);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 8px 12px;
    font-size: 0.95rem;
  }
  input[type="text"] {
    min-width: 240px;
  }
  input.day-input {
    width: 96px;
    min-width: 0;
  }
  button {
    background: var(--accent);
    color: #082f49;
    border: none;
    border-radius: 6px;
    padding: 8px 16px;
    font-size: 0.95rem;
    font-weight: 600;
    cursor: pointer;
  }
  button:hover { background: var(--accent-hover); }
  button.secondary {
    background: var(--surface);
    color: var(--text);
    border: 1px solid var(--border);
  }
  button.secondary:hover { background: #263449; }
  .error-banner {
    background: var(--danger-bg);
    border: 1px solid var(--danger);
    color: #fecaca;
    padding: 12px 16px;
    border-radius: 8px;
    margin-bottom: 20px;
    font-weight: 500;
  }
  .summary-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
    gap: 14px;
    margin-bottom: 24px;
  }
  .card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 16px;
  }
  .card-label {
    font-size: 0.8rem;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--muted);
    margin-bottom: 6px;
  }
  .card-value {
    font-size: 1.75rem;
    font-weight: 700;
    font-variant-numeric: tabular-nums;
  }
  .toolbar {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    margin-bottom: 14px;
  }
  .toolbar-left {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 10px;
  }
  label {
    color: var(--muted);
    font-size: 0.9rem;
  }
  .table-wrap {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 8px;
    overflow-x: auto;
  }
  table {
    width: 100%;
    border-collapse: collapse;
    font-size: 0.92rem;
  }
  th, td {
    text-align: left;
    padding: 10px 14px;
    border-bottom: 1px solid var(--border);
  }
  th {
    background: var(--surface-alt);
    color: var(--muted);
    font-weight: 600;
    font-size: 0.8rem;
    text-transform: uppercase;
    letter-spacing: 0.04em;
  }
  tbody tr:last-child td { border-bottom: none; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
  .state-exploited { color: var(--danger); font-weight: 700; }
  .state-overdue { color: var(--warn); font-weight: 700; }
  .state-open { color: var(--ok); font-weight: 600; }
  .accepted-badge { color: var(--accepted); font-weight: 600; }
  .empty-note {
    padding: 20px;
    text-align: center;
    color: var(--muted);
  }
  .query-note {
    color: var(--warn);
    font-size: 0.88rem;
    margin-bottom: 10px;
  }
</style>
</head>
<body>
<div class="container">
  <header>
    <h1>Exposure Operations Dashboard</h1>
    <form class="auth-bar" id="auth-form">
      <label for="token-input">Ops token</label>
      <input id="token-input" type="text" data-testid="dashboard-token" autocomplete="off" placeholder="Enter ops token">
      <button type="submit" data-testid="dashboard-open">Open</button>
    </form>
  </header>

  <div id="error-banner" class="error-banner" data-testid="dashboard-error" role="alert" hidden></div>

  <main id="fleet" hidden>
    <section class="summary-grid" aria-label="Fleet summary">
      <div class="card">
        <div class="card-label">Day</div>
        <div class="card-value" data-testid="summary-day">0</div>
      </div>
      <div class="card">
        <div class="card-label">Open Exposures</div>
        <div class="card-value" data-testid="summary-open-exposures">0</div>
      </div>
      <div class="card">
        <div class="card-label">Overdue</div>
        <div class="card-value" data-testid="summary-overdue">0</div>
      </div>
      <div class="card">
        <div class="card-label">Exploited Open</div>
        <div class="card-value" data-testid="summary-exploited-open">0</div>
      </div>
      <div class="card">
        <div class="card-label">Total Risk</div>
        <div class="card-value" data-testid="summary-risk">0</div>
      </div>
    </section>

    <div class="toolbar">
      <div class="toolbar-left">
        <label for="eco-select">Ecosystem</label>
        <select id="eco-select" data-testid="exposures-ecosystem">
          <option value="">All ecosystems</option>
          <option value="plain">plain</option>
          <option value="wren">wren</option>
          <option value="heron">heron</option>
          <option value="crane">crane</option>
        </select>
        <label for="as-of-input">As of</label>
        <input id="as-of-input" class="day-input" type="number" min="0" step="1" placeholder="latest" data-testid="filter-as-of">
        <label for="known-input">Known</label>
        <input id="known-input" class="day-input" type="number" min="0" step="1" placeholder="now" data-testid="filter-known">
      </div>
      <button type="button" class="secondary" data-testid="dashboard-refresh">Refresh</button>
    </div>

    <div id="query-note" class="query-note" hidden></div>

    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Deployment</th>
            <th>Advisory</th>
            <th>Package</th>
            <th>Version</th>
            <th>Via</th>
            <th>Fix By</th>
            <th>Accepted Until</th>
            <th>State</th>
          </tr>
        </thead>
        <tbody data-testid="exposures"></tbody>
      </table>
      <div id="empty-note" class="empty-note" hidden>No open exposures matching filter.</div>
    </div>
  </main>
</div>

<script>
(function () {
  "use strict";

  const authForm = document.getElementById("auth-form");
  const tokenInput = document.querySelector('[data-testid="dashboard-token"]');
  const refreshBtn = document.querySelector('[data-testid="dashboard-refresh"]');
  const errorEl = document.querySelector('[data-testid="dashboard-error"]');
  const fleetEl = document.getElementById("fleet");
  const ecoSelect = document.querySelector('[data-testid="exposures-ecosystem"]');
  const asOfInput = document.getElementById("as-of-input");
  const knownInput = document.getElementById("known-input");
  const queryNote = document.getElementById("query-note");
  const exposuresTbody = document.querySelector('[data-testid="exposures"]');
  const emptyNote = document.getElementById("empty-note");

  const summaryDay = document.querySelector('[data-testid="summary-day"]');
  const summaryOpen = document.querySelector('[data-testid="summary-open-exposures"]');
  const summaryOverdue = document.querySelector('[data-testid="summary-overdue"]');
  const summaryExploited = document.querySelector('[data-testid="summary-exploited-open"]');
  const summaryRisk = document.querySelector('[data-testid="summary-risk"]');

  let activeToken = null;
  let requestSeq = 0;

  function showError(message) {
    activeToken = null;
    fleetEl.hidden = true;
    exposuresTbody.replaceChildren();
    emptyNote.hidden = true;
    queryNote.hidden = true;
    errorEl.textContent = message;
    errorEl.hidden = false;
  }

  function renderExposures(exposures) {
    const frag = document.createDocumentFragment();
    for (const exp of exposures) {
      const id = exp.deployment_id + "/" + exp.advisory_id;
      const tr = document.createElement("tr");
      tr.setAttribute("data-testid", "exposure-" + id);

      const tdDep = document.createElement("td");
      tdDep.className = "mono";
      tdDep.textContent = exp.deployment_id;
      tr.appendChild(tdDep);

      const tdAdv = document.createElement("td");
      tdAdv.className = "mono";
      tdAdv.textContent = exp.advisory_id;
      tr.appendChild(tdAdv);

      const tdPkg = document.createElement("td");
      tdPkg.className = "mono";
      tdPkg.setAttribute("data-testid", "exposure-" + id + "-package");
      tdPkg.textContent = exp.ecosystem + " " + exp.package;
      tr.appendChild(tdPkg);

      const tdVer = document.createElement("td");
      tdVer.className = "mono";
      tdVer.setAttribute("data-testid", "exposure-" + id + "-version");
      tdVer.textContent = exp.version;
      tr.appendChild(tdVer);

      const tdVia = document.createElement("td");
      tdVia.className = "mono";
      tdVia.textContent = Array.isArray(exp.via) && exp.via.length > 0 ? exp.via.join(", ") : "-";
      tr.appendChild(tdVia);

      const tdDue = document.createElement("td");
      tdDue.className = "mono";
      tdDue.setAttribute("data-testid", "exposure-" + id + "-due");
      tdDue.textContent = String(exp.fix_by);
      tr.appendChild(tdDue);

      const tdAcc = document.createElement("td");
      tdAcc.className = exp.accepted_until !== null && exp.accepted_until !== undefined
        ? "mono accepted-badge"
        : "mono";
      tdAcc.textContent = exp.accepted_until !== null && exp.accepted_until !== undefined
        ? "day " + String(exp.accepted_until)
        : "-";
      tr.appendChild(tdAcc);

      const state = exp.exploited ? "exploited" : (exp.overdue ? "overdue" : "open");
      const tdState = document.createElement("td");
      tdState.setAttribute("data-testid", "exposure-" + id + "-state");
      tdState.className = "state-" + state;
      tdState.textContent = state;
      tr.appendChild(tdState);

      frag.appendChild(tr);
    }
    exposuresTbody.replaceChildren(frag);
    emptyNote.hidden = exposures.length > 0;
  }

  async function loadFleet(token) {
    const seq = ++requestSeq;
    if (!token) {
      showError("Invalid token: please enter the ops token.");
      return;
    }

    const eco = ecoSelect.value;
    const asOfVal = asOfInput.value.trim();
    const knownVal = knownInput.value.trim();

    const sumParams = new URLSearchParams();
    const expParams = new URLSearchParams();
    expParams.set("limit", "50");
    if (eco) {
      expParams.set("ecosystem", eco);
    }
    if (asOfVal !== "") {
      sumParams.set("as_of", asOfVal);
      expParams.set("as_of", asOfVal);
    }
    if (knownVal !== "") {
      sumParams.set("known", knownVal);
      expParams.set("known", knownVal);
    }

    const sumQs = sumParams.toString();
    const sumUrl = sumQs ? "/summary?" + sumQs : "/summary";
    const expUrl = "/exposures?" + expParams.toString();

    const headers = { "Authorization": "Bearer " + token };
    let sumResp;
    let expResp;
    try {
      [sumResp, expResp] = await Promise.all([
        fetch(sumUrl, { headers, cache: "no-store" }),
        fetch(expUrl, { headers, cache: "no-store" }),
      ]);
    } catch (_err) {
      if (seq !== requestSeq) return;
      showError("Unable to reach the Exposure service.");
      return;
    }

    if (seq !== requestSeq) return;

    if (sumResp.status === 401 || sumResp.status === 403) {
      let msg = "Invalid or unauthorized ops token.";
      try {
        const errData = await sumResp.json();
        if (errData && errData.error && errData.error.message) {
          msg = errData.error.message;
        }
      } catch (_ignored) {}
      showError(msg);
      return;
    }

    if (!sumResp.ok || !expResp.ok) {
      let msg = "Failed to load fleet data.";
      const bad = !sumResp.ok ? sumResp : expResp;
      try {
        const errData = await bad.json();
        if (errData && errData.error && errData.error.message) {
          msg = errData.error.message;
        }
      } catch (_ignored) {}
      if (activeToken === null) {
        showError(msg);
      } else {
        queryNote.textContent = msg;
        queryNote.hidden = false;
      }
      return;
    }

    let sumData;
    let expData;
    try {
      [sumData, expData] = await Promise.all([sumResp.json(), expResp.json()]);
    } catch (_err) {
      if (seq !== requestSeq) return;
      showError("Malformed response from service.");
      return;
    }

    if (seq !== requestSeq) return;

    activeToken = token;
    errorEl.hidden = true;
    errorEl.textContent = "";
    queryNote.hidden = true;
    queryNote.textContent = "";

    summaryDay.textContent = String(sumData.day);
    summaryOpen.textContent = String(sumData.open_exposures);
    summaryOverdue.textContent = String(sumData.overdue);
    summaryExploited.textContent = String(sumData.exploited_open);
    summaryRisk.textContent = String(sumData.risk);

    renderExposures(expData.exposures || []);
    fleetEl.hidden = false;
  }

  authForm.addEventListener("submit", function (ev) {
    ev.preventDefault();
    loadFleet(tokenInput.value);
  });

  refreshBtn.addEventListener("click", function () {
    loadFleet(activeToken !== null ? activeToken : tokenInput.value);
  });

  ecoSelect.addEventListener("change", function () {
    if (activeToken !== null) {
      loadFleet(activeToken);
    }
  });

  asOfInput.addEventListener("change", function () {
    if (activeToken !== null) {
      loadFleet(activeToken);
    }
  });

  knownInput.addEventListener("change", function () {
    if (activeToken !== null) {
      loadFleet(activeToken);
    }
  });
})();
</script>
</body>
</html>
"""
