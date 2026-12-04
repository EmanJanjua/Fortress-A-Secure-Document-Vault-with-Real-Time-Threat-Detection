import { initProtectedPage } from "../app.js";
import { api } from "../api.js";
import { navigateTo } from "../router.js";
import {
  esc,
  statusBadge,
  formatUtc,
  showToast,
  openModal,
  closeModal
} from "../ui.js";

const page = document.body.dataset.auditPage;

document.addEventListener("DOMContentLoaded", () => {
  if (page === "logs") {
    initProtectedPage({
      title: "Immutable Audit Trail",
      subtitle: "Read-only cryptographic audit log (vw_AuditorLog & TR_ProtectAuditLog)",
      activeMenuKey: "audit",
      allowedRoles: [1, 2, 6],
      onReady: () => renderAuditLogs()
    });
  } else if (page === "verify") {
    initProtectedPage({
      title: "Audit Hash-Chain Verification",
      subtitle: "Mathematical verification of SHA-256 PrevHash -> EntryHash integrity",
      activeMenuKey: "verify",
      allowedRoles: [1, 2, 6],
      onReady: () => renderAuditVerification()
    });
  }
});

async function renderAuditLogs() {
  const root = document.getElementById("audit-root");
  const logs = await api.getAuditLogs();
  let search = "";
  let resultFilter = "";
  let overrideOnly = false;

  function draw() {
    const filtered = logs.filter(l => {
      const q = search.toLowerCase();
      const matchQ = !q || l.action.toLowerCase().includes(q) || (l.resource || "").toLowerCase().includes(q) || l.performerEmail.toLowerCase().includes(q);
      const matchR = !resultFilter || l.result === resultFilter;
      const matchO = !overrideOnly || l.isOverride;
      return matchQ && matchR && matchO;
    });

    root.innerHTML = `
      <div class="page-toolbar">
        <div class="toolbar-filters">
          <input id="al-search" class="form-control" style="width:230px;" placeholder="Search action, email, resource..." value="${esc(search)}" />
          <select id="al-result" class="form-select" style="width:155px;">
            <option value="">All Results</option>
            <option value="Allowed" ${resultFilter==="Allowed"?"selected":""}>Allowed</option>
            <option value="Denied" ${resultFilter==="Denied"?"selected":""}>Denied</option>
          </select>
          <label style="display:inline-flex; align-items:center; gap:7px; font-size:13px; font-weight:600;">
            <input type="checkbox" id="al-override" ${overrideOnly ? "checked" : ""} /> Overrides Only
          </label>
        </div>
        <div class="table-actions">
          <button type="button" class="btn btn-secondary" id="al-export-btn">Export CSV (Demo)</button>
          <button type="button" class="btn btn-primary" id="al-go-verify">Verify Hash Chain</button>
        </div>
      </div>

      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>LogId</th>
              <th>Timestamp (UTC)</th>
              <th>Performer</th>
              <th>Action</th>
              <th>Resource</th>
              <th>Result</th>
              <th>Override</th>
              <th>EntryHash</th>
              <th>Details</th>
            </tr>
          </thead>
          <tbody>
            ${filtered.length === 0 ? `<tr><td colspan="9" style="text-align:center; padding:26px;">No audit records match filters.</td></tr>` : filtered.map(l => `
              <tr>
                <td class="mono">#${l.logId}</td>
                <td class="text-muted">${formatUtc(l.timestamp)}</td>
                <td><strong>${esc(l.performedBy)}</strong><div class="form-hint">${esc(l.performerRole)}</div></td>
                <td class="mono">${esc(l.action)}</td>
                <td>${esc(l.resource || "—")}</td>
                <td>${statusBadge(l.result)}</td>
                <td>${l.isOverride ? `<span class="badge badge-warn">Override</span>` : "—"}</td>
                <td class="mono">${esc(l.entryHash.slice(0, 10))}...</td>
                <td><button type="button" class="btn btn-ghost btn-sm" data-al-detail="${l.logId}">Inspect</button></td>
              </tr>
            `).join("")}
          </tbody>
        </table>
      </div>
    `;

    document.getElementById("al-search")?.addEventListener("input", e => { search = e.target.value; draw(); });
    document.getElementById("al-result")?.addEventListener("change", e => { resultFilter = e.target.value; draw(); });
    document.getElementById("al-override")?.addEventListener("change", e => { overrideOnly = e.target.checked; draw(); });
    document.getElementById("al-go-verify")?.addEventListener("click", () => navigateTo("pages/audit/audit-verification.html"));
    document.getElementById("al-export-btn")?.addEventListener("click", () => {
      const header = "LogId,Timestamp,Performer,Action,Resource,Result,IsOverride,EntryHash\n";
      const rows = filtered.map(l => `${l.logId},"${l.timestamp}","${l.performerEmail}","${l.action}","${(l.resource||"").replace(/"/g,'""')}",${l.result},${l.isOverride},${l.entryHash}`).join("\n");
      const blob = new Blob([header + rows], { type: "text/csv;charset=utf-8;" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "fortress_audit_export.csv";
      a.click();
      URL.revokeObjectURL(url);
      showToast("Exported sanitized audit CSV.", "success");
    });
    root.querySelectorAll("[data-al-detail]").forEach(b => b.addEventListener("click", () => {
      const entry = logs.find(x => x.logId === Number(b.dataset.alDetail));
      openAuditDetailModal(entry);
    }));
  }

  draw();
}

function openAuditDetailModal(entry) {
  openModal({
    title: `Audit Entry #${entry.logId}`,
    maxWidth: "580px",
    bodyHtml: `
      <div style="display:grid; gap:9px; font-size:13px;">
        <div><span class="text-muted">Timestamp (UTC):</span> <strong>${formatUtc(entry.timestamp)}</strong></div>
        <div><span class="text-muted">Performer:</span> <strong>${esc(entry.performedBy)}</strong> (${esc(entry.performerEmail)} &bull; ${esc(entry.performerRole)})</div>
        <div><span class="text-muted">Action:</span> <code class="mono">${esc(entry.action)}</code></div>
        <div><span class="text-muted">Resource:</span> ${esc(entry.resource || "—")}</div>
        <div><span class="text-muted">Result:</span> ${statusBadge(entry.result)} &nbsp; <span class="text-muted">Override:</span> ${entry.isOverride ? "Yes" : "No"}</div>
        <div><span class="text-muted">IP / Device:</span> ${esc(entry.ipOrDevice || "—")}</div>
        <div class="form-group" style="margin-top:6px;">
          <label class="form-label">PrevHash (SHA-256)</label>
          <input class="form-control mono" readonly value="${esc(entry.prevHash)}" />
        </div>
        <div class="form-group">
          <label class="form-label">EntryHash (SHA-256)</label>
          <input class="form-control mono" readonly value="${esc(entry.entryHash)}" />
        </div>
      </div>
    `,
    footerHtml: `<button type="button" class="btn btn-primary" id="ad-close">Close</button>`,
    onMount: () => document.getElementById("ad-close")?.addEventListener("click", closeModal)
  });
}

async function renderAuditVerification() {
  const root = document.getElementById("audit-root");
  let lastResult = await api.verifyAuditChain();

  function draw() {
    root.innerHTML = `
      <div class="frost-panel-strong" style="margin-bottom:18px;">
        <div class="panel-header">
          <div>
            <h2 style="font-size:18px; font-weight:700;">Cryptographic Hash-Chain Verifier</h2>
            <p class="form-hint">Walks every row in <code>dbo.AuditLog</code> chronologically and validates <code>EntryHash = SHA256(CanonicalFields || PrevHash)</code>.</p>
          </div>
          <span class="badge ${lastResult.isValid ? "badge-success" : "badge-danger"}">
            ${lastResult.isValid ? "CHAIN INTACT" : "TAMPERING DETECTED"}
          </span>
        </div>

        <div class="alert ${lastResult.isValid ? "alert-success" : "alert-danger"}" style="margin:14px 0;">
          <div>
            <strong>Verification Output:</strong> ${esc(lastResult.message)}<br>
            <span class="form-hint">Entries Checked: ${lastResult.totalChecked} &bull; Tampered LogId: ${lastResult.tamperedLogId ?? "None"}</span>
          </div>
        </div>

        <div class="table-actions">
          <button type="button" class="btn btn-primary" id="av-run-btn">VERIFY HASH CHAIN INTEGRITY</button>
          <button type="button" class="btn btn-secondary" id="av-tamper-btn">Simulate Database Tampering (Demo)</button>
          <button type="button" class="btn btn-ghost" id="av-restore-btn">Restore Demo Chain</button>
        </div>
      </div>

      <div class="beige-panel">
        <div class="panel-title" style="margin-bottom:6px;">How Backend Tamper-Evidence Works</div>
        <ul style="list-style:disc; padding-left:20px; font-size:13px; color:var(--text-secondary);">
          <li>Database trigger <code>TR_ProtectAuditLog</code> blocks all direct SQL <code>UPDATE</code> and <code>DELETE</code> statements.</li>
          <li>Every insert locks the chain in C#, reads the previous row's <code>EntryHash</code> (or 32 zero bytes for row #1), and hashes ISO-8601 UTC canonical fields.</li>
          <li>Clicking <strong>Simulate Database Tampering</strong> alters a prototype entry's action string to demonstrate how verification pinpoints the exact altered <code>LogId</code>.</li>
        </ul>
      </div>
    `;

    document.getElementById("av-run-btn")?.addEventListener("click", async () => {
      lastResult = await api.verifyAuditChain();
      draw();
      showToast(lastResult.message, lastResult.isValid ? "success" : "danger");
    });

    document.getElementById("av-tamper-btn")?.addEventListener("click", async () => {
      const t = await api.simulateTamperDemo();
      lastResult = await api.verifyAuditChain();
      draw();
      showToast(`Simulated tampering on LogId #${t.tamperedLogId}. Chain verification flagged it!`, "warn");
    });

    document.getElementById("av-restore-btn")?.addEventListener("click", async () => {
      await api.restoreTamperDemo();
      lastResult = await api.verifyAuditChain();
      draw();
      showToast("Demo audit chain restored.", "success");
    });
  }

  draw();
}
