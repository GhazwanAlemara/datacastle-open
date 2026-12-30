"""XSS-safe dark-mode self-hosted Web UI for DataCastle Open v2.0."""

from __future__ import annotations

WEB_UI_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>DataCastle Open | Self-Hosted EU Compliance &amp; Freight Vault</title>
<style>
  :root { --bg: #0b0e14; --surface: #121722; --border: #242c3d; --text: #e6edf7; --muted: #8b98b0; --accent: #facc15; --green: #34d399; --red: #f87171; }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: var(--bg); color: var(--text); overflow-x: hidden; }
  .topbar { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px; padding: 14px 20px; background: var(--surface); border-bottom: 1px solid var(--border); }
  .brand { display: flex; align-items: center; gap: 12px; min-width: 0; }
  .mark { width: 36px; height: 36px; border-radius: 8px; background: var(--accent); color: #111; font-weight: 900; font-size: 13px; display: inline-flex; align-items: center; justify-content: center; flex-shrink: 0; }
  .title { font-weight: 800; font-size: 16px; }
  .sub { font-size: 12px; color: var(--muted); }
  .actions { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; }
  .badge { padding: 5px 10px; border-radius: 999px; font-size: 12px; font-family: ui-monospace, monospace; background: #1b2230; border: 1px solid var(--border); }
  .badge.ok { color: var(--green); border-color: rgba(52,211,153,0.45); }
  .badge.bad { color: var(--red); border-color: rgba(248,113,113,0.5); }
  .cta { padding: 7px 14px; border-radius: 999px; background: var(--accent); color: #111; font-weight: 800; font-size: 12px; text-decoration: none; white-space: nowrap; }
  .wrap { max-width: 1120px; margin: 0 auto; padding: 20px; display: flex; flex-direction: column; gap: 18px; }
  .tabs { display: flex; flex-wrap: wrap; gap: 8px; }
  .tab { background: var(--surface); color: var(--text); border: 1px solid var(--border); border-radius: 8px; padding: 9px 14px; font-size: 13px; font-weight: 700; cursor: pointer; }
  .tab.active { background: var(--accent); color: #111; border-color: var(--accent); }
  .panel { background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 18px; min-width: 0; }
  .hidden { display: none; }
  label { display: block; font-size: 12px; color: var(--muted); margin: 10px 0 4px; font-weight: 600; }
  textarea, input { width: 100%; background: #0d111a; color: var(--text); border: 1px solid var(--border); border-radius: 8px; padding: 9px 11px; font-size: 13px; font-family: ui-monospace, monospace; min-width: 0; }
  .btn { margin-top: 12px; background: var(--accent); color: #111; border: none; border-radius: 8px; padding: 9px 16px; font-weight: 800; font-size: 13px; cursor: pointer; }
  pre { background: #080b10; border: 1px solid var(--border); border-radius: 8px; padding: 12px; color: var(--green); font-size: 12px; overflow-x: auto; max-width: 100%; margin: 12px 0 0; }
  .table-wrap { overflow-x: auto; max-width: 100%; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; }
  th, td { padding: 8px 10px; border-bottom: 1px solid var(--border); text-align: left; white-space: nowrap; }
  th { color: var(--muted); font-size: 11px; text-transform: uppercase; }
  .mono { font-family: ui-monospace, monospace; }
  .footer { max-width: 1120px; margin: 0 auto; padding: 12px 20px 28px; display: flex; flex-wrap: wrap; justify-content: space-between; gap: 10px; font-size: 12px; color: var(--muted); }
  .footer a { color: var(--accent); text-decoration: none; }
</style>
</head>
<body>
<header class="topbar">
  <div class="brand">
    <span class="mark" aria-hidden="true">DC</span>
    <div>
      <div class="title">DataCastle Open v2.0</div>
      <div class="sub">Self-Hosted EU Freight, TARIC &amp; EU AI Act Engine &middot; AGPL-3.0</div>
    </div>
  </div>
  <div class="actions">
    <span id="chain-badge" class="badge">Ledger: Checking</span>
    <a class="cta" href="https://datacastle.eu/open#founding" target="_blank" rel="noreferrer">Skip Docker &rarr; EU Cloud (&euro;74/mo)</a>
  </div>
</header>

<main class="wrap">
  <div class="tabs" role="tablist">
    <button type="button" class="tab active" data-tab="reconcile">3-Way Freight Reconciliation</button>
    <button type="button" class="tab" data-tab="taric">EU TARIC / CN Validator</button>
    <button type="button" class="tab" data-tab="aiact">EU AI Act Classifier</button>
  </div>

  <section id="panel-reconcile" class="panel">
    <label for="inv">Commercial Invoice Items (JSON)</label>
    <textarea id="inv" rows="4">[{"sku":"VLV-8481","description":"Hydraulic Valve","quantity":120,"unitPrice":145,"totalValue":17400,"weightKg":620,"tariffCode":"8481.80.59"}]</textarea>
    <label for="pack">Packing List / CMR Items (JSON)</label>
    <textarea id="pack" rows="4">[{"sku":"VLV-8481","description":"Hydraulic Valve","quantity":116,"weightKg":695,"tariffCode":"8481.20.90"}]</textarea>
    <button type="button" class="btn" id="btn-rec">Verify Locally &amp; Seal</button>
    <pre id="out-rec">Ready.</pre>
  </section>

  <section id="panel-taric" class="panel hidden">
    <label for="taric-code">8-digit CN or 10-digit EU TARIC Code</label>
    <input id="taric-code" value="8481.80.59" />
    <label for="taric-desc">Goods Description (optional)</label>
    <input id="taric-desc" value="Hydraulic pressure control valve" />
    <button type="button" class="btn" id="btn-taric">Validate Code &amp; Seal</button>
    <pre id="out-taric">Ready.</pre>
  </section>

  <section id="panel-aiact" class="panel hidden">
    <label for="ai-desc">AI System Description</label>
    <textarea id="ai-desc" rows="3">Automated resume screening and candidate ranking model for EU hiring teams.</textarea>
    <label for="ai-sector">Sector (optional)</label>
    <input id="ai-sector" value="hr" />
    <button type="button" class="btn" id="btn-ai">Classify EU AI Act Risk &amp; Seal</button>
    <pre id="out-ai">Ready.</pre>
  </section>

  <section class="panel">
    <div style="display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:8px;">
      <strong style="font-size:15px;">SQLite Hash-Chained Seal Ledger</strong>
      <button type="button" class="tab" id="btn-refresh">Refresh Ledger</button>
    </div>
    <div class="table-wrap">
      <table>
        <thead>
          <tr><th>Seq</th><th>Time (UTC)</th><th>Kind</th><th>Status</th><th>Payload SHA-256</th><th>Entry Hash</th></tr>
        </thead>
        <tbody id="seals-body"></tbody>
      </table>
    </div>
  </section>
</main>

<footer class="footer">
  <span>DataCastle Open v2.0 &middot; AGPL-3.0 + /ee/ Commercial &middot; Data Genius LLC</span>
  <span><a href="https://github.com/GhazwanAlemara/datacastle-open" target="_blank" rel="noreferrer">GitHub</a> &middot; <a href="https://datacastle.eu/open" target="_blank" rel="noreferrer">EU Cloud</a></span>
</footer>

<script>
"use strict";
function el(id) { return document.getElementById(id); }
function node(tag, cls, text) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined && text !== null) n.textContent = String(text);
  return n;
}

document.querySelectorAll("[data-tab]").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll("[data-tab]").forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    ["reconcile", "taric", "aiact"].forEach((k) => {
      el("panel-" + k).classList.toggle("hidden", k !== btn.dataset.tab);
    });
  });
});

async function postJson(url, body, outId) {
  const out = el(outId);
  try {
    const res = await fetch(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    const data = await res.json();
    out.textContent = JSON.stringify(data, null, 2);
    await refreshLedger();
  } catch (err) {
    out.textContent = "Error: " + err.message;
  }
}

async function refreshLedger() {
  const badge = el("chain-badge");
  const tbody = el("seals-body");
  try {
    const [sealsRes, verRes] = await Promise.all([fetch("/api/seals?limit=25"), fetch("/api/ledger/verify")]);
    const seals = await sealsRes.json();
    const ver = await verRes.json();
    badge.textContent = ver.valid ? "Ledger: VALID (" + ver.checked + ")" : "Ledger: BROKEN @ seq " + ver.broken_at_seq;
    badge.className = ver.valid ? "badge ok" : "badge bad";
    tbody.textContent = "";
    (seals.seals || []).forEach((s) => {
      const tr = node("tr");
      tr.append(
        node("td", "mono", s.seq),
        node("td", "mono", String(s.timestamp || "").slice(11, 19)),
        node("td", "mono", s.kind),
        node("td", "mono", s.status),
        node("td", "mono", String(s.payload_sha256 || "").slice(0, 12)),
        node("td", "mono", String(s.entry_hash || "").slice(0, 12))
      );
      tbody.appendChild(tr);
    });
  } catch (err) {
    badge.textContent = "Ledger: Error";
    badge.className = "badge bad";
  }
}

el("btn-rec").addEventListener("click", () => {
  try {
    postJson("/api/reconcile", { invoice_items: JSON.parse(el("inv").value), packing_items: JSON.parse(el("pack").value) }, "out-rec");
  } catch (err) {
    el("out-rec").textContent = "Invalid JSON: " + err.message;
  }
});
el("btn-taric").addEventListener("click", () => postJson("/api/taric", { tariff_code: el("taric-code").value, goods_description: el("taric-desc").value }, "out-taric"));
el("btn-ai").addEventListener("click", () => postJson("/api/ai-act", { system_description: el("ai-desc").value, sector: el("ai-sector").value }, "out-ai"));
el("btn-refresh").addEventListener("click", refreshLedger);
refreshLedger();
</script>
</body>
</html>
"""
