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
      subtitle: "Read-only activity and security event log",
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
  let logs = await api.getAuditLogs({ limit: 1500 });
  let search = "";
  let roleFilter = "";
  let categoryFilter = "";
  let resultFilter = "";
  let overrideOnly = false;
  let dateFrom = "";
  let dateTo = "";

  function draw() {
    const filtered = logs.filter(l => {
      const q = search.toLowerCase();
      const action = (l.action || "").toLowerCase();
      const resource = (l.resource || "").toLowerCase();
      const email = (l.performerEmail || "").toLowerCase();
      const performer = (l.performedBy || "").toLowerCase();
      const matchQ = !q || action.includes(q) || resource.includes(q) || email.includes(q) || performer.includes(q);
      const matchRole = !roleFilter || (l.performerRole || "") === roleFilter;
      const matchCat = !categoryFilter || (l.category || "") === categoryFilter;
      const matchR = !resultFilter || l.result === resultFilter;
      const matchO = !overrideOnly || Boolean(l.isOverride);

      let matchDate = true;
      if (dateFrom || dateTo) {
        const tsDate = String(l.timestamp || "").slice(0, 10);
        if (dateFrom && tsDate < dateFrom) matchDate = false;
        if (dateTo && tsDate > dateTo) matchDate = false;
      }

      return matchQ && matchRole && matchCat && matchR && matchO && matchDate;
    });

    root.innerHTML = `
      <div class="page-toolbar" style="flex-wrap:wrap; gap:10px;">
        <div class="toolbar-filters" style="flex-wrap:wrap;">
          <input id="al-search" class="form-control" style="width:210px;" placeholder="Search user, action, resource..." value="${esc(search)}" />
          <select id="al-role" class="form-select" style="width:145px;">
            <option value="">All Roles</option>
            <option value="Super User" ${roleFilter==="Super User"?"selected":""}>Super User</option>
            <option value="Security Admin" ${roleFilter==="Security Admin"?"selected":""}>Security Admin</option>
            <option value="Vault Manager" ${roleFilter==="Vault Manager"?"selected":""}>Vault Manager</option>
            <option value="Member" ${roleFilter==="Member"?"selected":""}>Member</option>
            <option value="Guest" ${roleFilter==="Guest"?"selected":""}>Guest</option>
            <option value="Auditor" ${roleFilter==="Auditor"?"selected":""}>Auditor</option>
            <option value="System" ${roleFilter==="System"?"selected":""}>System</option>
          </select>
          <select id="al-category" class="form-select" style="width:140px;">
            <option value="">All Events</option>
            <option value="Auth" ${categoryFilter==="Auth"?"selected":""}>Auth</option>
            <option value="Users" ${categoryFilter==="Users"?"selected":""}>Users</option>
            <option value="Vaults" ${categoryFilter==="Vaults"?"selected":""}>Vaults</option>
            <option value="Files" ${categoryFilter==="Files"?"selected":""}>Files</option>
            <option value="Sharing" ${categoryFilter==="Sharing"?"selected":""}>Sharing</option>
            <option value="Threats" ${categoryFilter==="Threats"?"selected":""}>Threats</option>
            <option value="Audit" ${categoryFilter==="Audit"?"selected":""}>Audit</option>
          </select>
          <select id="al-result" class="form-select" style="width:130px;">
            <option value="">All Results</option>
            <option value="Allowed" ${resultFilter==="Allowed"?"selected":""}>Allowed</option>
            <option value="Denied" ${resultFilter==="Denied"?"selected":""}>Denied</option>
          </select>
          <input id="al-from" type="date" class="form-control" style="width:145px;" title="From Date (UTC)" value="${esc(dateFrom)}" />
          <input id="al-to" type="date" class="form-control" style="width:145px;" title="To Date (UTC)" value="${esc(dateTo)}" />
          <label style="display:inline-flex; align-items:center; gap:7px; font-size:13px; font-weight:600;">
            <input type="checkbox" id="al-override" ${overrideOnly ? "checked" : ""} /> Overrides Only
          </label>
        </div>
        <div class="table-actions">
          <button type="button" class="btn btn-ghost btn-sm" id="al-refresh-btn">Refresh</button>
          <button type="button" class="btn btn-secondary" id="al-export-btn">Export CSV (${filtered.length})</button>
          <button type="button" class="btn btn-primary" id="al-go-verify">Verify Hash Chain</button>
        </div>
      </div>

      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>LogId</th>
              <th>Timestamp (PKT)</th>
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
                <td><strong>${esc(l.performedBy || "SYSTEM")}</strong><div class="form-hint">${esc(l.performerRole || "System")}</div></td>
                <td class="mono">${esc(l.action || "")}</td>
                <td>${esc(l.resource || "—")}</td>
                <td>${statusBadge(l.result)}</td>
                <td>${l.isOverride ? `<span class="badge badge-warn">Override</span>` : "—"}</td>
                <td class="mono">${esc((l.entryHash || "").slice(0, 10))}...</td>
                <td><button type="button" class="btn btn-ghost btn-sm" data-al-detail="${l.logId}">Inspect</button></td>
              </tr>
            `).join("")}
          </tbody>
        </table>
      </div>
    `;

    document.getElementById("al-search")?.addEventListener("input", e => { search = e.target.value; draw(); });
    document.getElementById("al-role")?.addEventListener("change", e => { roleFilter = e.target.value; draw(); });
    document.getElementById("al-category")?.addEventListener("change", e => { categoryFilter = e.target.value; draw(); });
    document.getElementById("al-result")?.addEventListener("change", e => { resultFilter = e.target.value; draw(); });
    document.getElementById("al-from")?.addEventListener("change", e => { dateFrom = e.target.value; draw(); });
    document.getElementById("al-to")?.addEventListener("change", e => { dateTo = e.target.value; draw(); });
    document.getElementById("al-override")?.addEventListener("change", e => { overrideOnly = e.target.checked; draw(); });
    document.getElementById("al-go-verify")?.addEventListener("click", () => navigateTo("pages/audit/audit-verification.html"));
    document.getElementById("al-refresh-btn")?.addEventListener("click", async () => {
      try {
        logs = await api.getAuditLogs({ limit: 1500 });
        draw();
        showToast("Audit trail refreshed.", "success");
      } catch (err) {
        showToast(err?.message || "Failed to refresh audit trail.", "danger");
      }
    });
    document.getElementById("al-export-btn")?.addEventListener("click", () => {
      const header = "LogId,Timestamp,Performer,Role,Action,Resource,Result,IsOverride,PrevHash,EntryHash\n";
      const rows = filtered.map(l => `${l.logId},"${l.timestamp}","${(l.performerEmail||"").replace(/"/g,'""')}","${(l.performerRole||"").replace(/"/g,'""')}","${(l.action||"").replace(/"/g,'""')}","${(l.resource||"").replace(/"/g,'""')}",${l.result},${l.isOverride},"${l.prevHash||""}","${l.entryHash||""}"`).join("\n");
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
      if (entry) openAuditDetailModal(entry);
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
        <div><span class="text-muted">Timestamp (PKT):</span> <strong>${formatUtc(entry.timestamp)}</strong></div>
        <div><span class="text-muted">Performer:</span> <strong>${esc(entry.performedBy || "SYSTEM")}</strong> (${esc(entry.performerEmail || "N/A")} &bull; ${esc(entry.performerRole || "System")})</div>
        <div><span class="text-muted">Action:</span> <code class="mono">${esc(entry.action || "")}</code></div>
        <div><span class="text-muted">Resource:</span> ${esc(entry.resource || "—")}</div>
        <div><span class="text-muted">Result:</span> ${statusBadge(entry.result)} &nbsp; <span class="text-muted">Override:</span> ${entry.isOverride ? `<span class="badge badge-warn">Yes (Bypassed Restriction)</span>` : "No"}</div>
        <div><span class="text-muted">IP / Device:</span> ${esc(entry.ipOrDevice || "—")}</div>
        <div class="form-group" style="margin-top:6px;">
          <label class="form-label">PrevHash (SHA-256)</label>
          <input class="form-control mono" readonly value="${esc(entry.prevHash || "")}" />
        </div>
        <div class="form-group">
          <label class="form-label">EntryHash (SHA-256)</label>
          <input class="form-control mono" readonly value="${esc(entry.entryHash || "")}" />
        </div>
      </div>
    `,
    footerHtml: `<button type="button" class="btn btn-primary" id="ad-close">Close</button>`,
    onMount: () => document.getElementById("ad-close")?.addEventListener("click", closeModal)
  });
}

function getVerificationUiMeta(result) {
  if (!result) {
    return {
      badgeCls: "badge-warn",
      badgeText: "VERIFICATION COULD NOT BE COMPLETED",
      alertCls: "alert-warn"
    };
  }
  const status = result.status || (result.isValid ? "ChainIntact" : "TamperingDetected");
  if (status === "ChainIntact" && result.isValid === true) {
    return { badgeCls: "badge-success", badgeText: "CHAIN INTACT", alertCls: "alert-success" };
  }
  if (status === "TamperingDetected") {
    return { badgeCls: "badge-danger", badgeText: "TAMPERING DETECTED", alertCls: "alert-danger" };
  }
  if (status === "VerificationFailed") {
    return { badgeCls: "badge-danger", badgeText: "VERIFICATION FAILED", alertCls: "alert-danger" };
  }
  return { badgeCls: "badge-warn", badgeText: "VERIFICATION COULD NOT BE COMPLETED", alertCls: "alert-warn" };
}

async function renderAuditVerification() {
  const root = document.getElementById("audit-root");
  let lastResult = null;
  let running = false;

  async function runVerification(showNotice = false) {
    if (running) return;
    running = true;
    draw();
    try {
      lastResult = await api.verifyAuditChain();
      if (showNotice) {
        showToast(lastResult.message || "Verification finished.", lastResult.isValid ? "success" : "danger");
      }
    } catch (err) {
      lastResult = {
        status: "VerificationCouldNotBeCompleted",
        isValid: false,
        tamperedLogId: null,
        totalChecked: 0,
        brokenCount: 0,
        brokenLogIds: [],
        message: err?.message || "Verification could not be completed due to an API error."
      };
      showToast(lastResult.message, "danger");
    } finally {
      running = false;
      draw();
    }
  }

  function draw() {
    const meta = getVerificationUiMeta(lastResult);
    const brokenList = Array.isArray(lastResult?.brokenLogIds) && lastResult.brokenLogIds.length > 0
      ? ` &bull; Broken LogIds: ${lastResult.brokenLogIds.map(id => `#${id}`).join(", ")}`
      : "";

    root.innerHTML = `
      <div class="frost-panel-strong" style="margin-bottom:18px;">
        <div class="panel-header">
          <div>
            <h2 style="font-size:18px; font-weight:700;">Cryptographic Hash-Chain Verifier</h2>
            <p class="form-hint">Walks every row in <code>dbo.AuditLog</code> chronologically and validates <code>EntryHash = SHA256(CanonicalFields || PrevHash)</code>.</p>
          </div>
          <span class="badge ${running ? "badge-info" : meta.badgeCls}">
            ${running ? "VERIFYING..." : meta.badgeText}
          </span>
        </div>

        <div class="alert ${running ? "alert-info" : meta.alertCls}" style="margin:14px 0;">
          <div>
            <strong>Verification Output:</strong> ${esc(running ? "Checking complete audit history..." : (lastResult?.message || "Ready to verify."))}<br>
            ${lastResult && !running ? `<span class="form-hint">Entries Checked: ${lastResult.totalChecked ?? 0} &bull; Broken Count: ${lastResult.brokenCount ?? 0} &bull; First Tampered LogId: ${lastResult.tamperedLogId ?? "None"}${esc(brokenList)}</span>` : ""}
          </div>
        </div>

        <div class="table-actions">
          <button type="button" class="btn btn-primary" id="av-run-btn" ${running ? "disabled" : ""}>
            ${running ? "Verifying Hash Chain..." : "VERIFY HASH CHAIN INTEGRITY"}
          </button>
          <button type="button" class="btn btn-secondary" id="av-go-logs">Inspect Audit Trail</button>
        </div>
      </div>

      <div class="beige-panel">
        <div class="panel-title" style="margin-bottom:6px;">How Hash-Chain Verification Works</div>
        <p style="font-size:13px; color:var(--text-secondary);">
          Every audit record computes a SHA-256 fingerprint from its fields and the previous row&apos;s <code>EntryHash</code> (<code>PrevHash</code>).
          If any historical record is edited, deleted, or reordered, recalculating the chain exposes the exact <code>LogId</code> where integrity broke.
        </p>
      </div>
    `;

    document.getElementById("av-run-btn")?.addEventListener("click", () => runVerification(true));
    document.getElementById("av-go-logs")?.addEventListener("click", () => navigateTo("pages/audit/audit-logs.html"));
  }

  await runVerification(false);
}
