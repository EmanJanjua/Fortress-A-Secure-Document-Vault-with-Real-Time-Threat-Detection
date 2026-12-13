import { initProtectedPage } from "../app.js";
import { api } from "../api.js";
import { navigateTo, getQueryParam } from "../router.js";
import {
  esc,
  statusBadge,
  formatUtc,
  showToast,
  openModal,
  closeModal,
  confirmDialog,
  promptStepUpOtpModal
} from "../ui.js";

document.addEventListener("DOMContentLoaded", () => {
  initProtectedPage({
    title: "Secure File Sharing",
    subtitle: "Time-limited, view-capped sharing links protected by Step-Up 2FA",
    activeMenuKey: "sharing",
    allowedRoles: [1, 3, 4],
    onReady: user => renderShareLinks(user)
  });
});

async function renderShareLinks(user) {
  const root = document.getElementById("sharing-root");
  let links = await api.getShareLinks();
  let filterStatus = "";

  const preselectedFileId = getQueryParam("createForFileId");

  async function draw() {
    const filtered = links.filter(l => !filterStatus || l.computedStatus === filterStatus);

    root.innerHTML = `
      <div class="page-toolbar">
        <div class="toolbar-filters">
          <select id="sl-filter" class="form-select" style="width:180px;">
            <option value="">All Link States</option>
            <option value="Active" ${filterStatus === "Active" ? "selected" : ""}>Active</option>
            <option value="Expired" ${filterStatus === "Expired" ? "selected" : ""}>Expired</option>
            <option value="Exhausted" ${filterStatus === "Exhausted" ? "selected" : ""}>Exhausted</option>
            <option value="Revoked" ${filterStatus === "Revoked" ? "selected" : ""}>Revoked</option>
          </select>
        </div>
        <button type="button" class="btn btn-primary" id="sl-create-btn">+ Create Share Link (OTP)</button>
      </div>

      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>Document</th>
              <th>Vault</th>
              <th>Views Used</th>
              <th>Expires At</th>
              <th>Status</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            ${filtered.length === 0 ? `<tr><td colspan="6" style="text-align:center; padding:26px;">No share links found.</td></tr>` : filtered.map(l => `
              <tr>
                <td><strong>${esc(l.fileName)}</strong><div class="form-hint">By ${esc(l.createdByName)}</div></td>
                <td>${esc(l.vaultName)}</td>
                <td><strong>${l.viewsUsed}</strong> / ${l.maxViews}</td>
                <td class="text-muted">${formatUtc(l.expiresAt)}</td>
                <td>${statusBadge(l.computedStatus)}</td>
                <td>
                  <div class="table-actions">
                    <button type="button" class="btn btn-ghost btn-sm" data-sl-details="${l.linkId}">Details</button>
                    ${l.rawToken ? `<button type="button" class="btn btn-secondary btn-sm" data-sl-open="${esc(l.rawToken)}">Open Portal</button>` : ""}
                    ${l.computedStatus === "Active" ? `<button type="button" class="btn btn-ghost btn-sm" data-sl-revoke="${l.linkId}">Revoke</button>` : ""}
                  </div>
                </td>
              </tr>
            `).join("")}
          </tbody>
        </table>
      </div>
    `;

    document.getElementById("sl-filter")?.addEventListener("change", e => { filterStatus = e.target.value; draw(); });
    document.getElementById("sl-create-btn")?.addEventListener("click", () => openCreateShareModal(user, null, async () => { links = await api.getShareLinks(); draw(); }));
    root.querySelectorAll("[data-sl-open]").forEach(b => b.addEventListener("click", () => navigateTo("pages/sharing/shared-access.html", { token: b.dataset.slOpen })));
    root.querySelectorAll("[data-sl-details]").forEach(b => b.addEventListener("click", () => {
      const link = links.find(x => x.linkId === Number(b.dataset.slDetails));
      openShareDetailsModal(link);
    }));
    root.querySelectorAll("[data-sl-revoke]").forEach(b => b.addEventListener("click", () => {
      const link = links.find(x => x.linkId === Number(b.dataset.slRevoke));
      confirmDialog({
        title: "Revoke Share Link",
        message: `Immediately revoke link #${link.linkId} for "${link.fileName}"?`,
        confirmLabel: "Revoke Link",
        onConfirm: async () => {
          await api.revokeShareLink(link.linkId);
          showToast("Share link revoked.", "warn");
          links = await api.getShareLinks();
          draw();
        }
      });
    }));
  }

  await draw();
  if (preselectedFileId) {
    openCreateShareModal(user, Number(preselectedFileId), async () => { links = await api.getShareLinks(); draw(); });
  }
}

async function openCreateShareModal(user, preFileId, onDone) {
  const vaults = await api.getVaults();
  const fileOptions = [];
  for (const v of vaults) {
    if (v.classification === "TopSecret" && !user.isSystemAccount) continue;
    try {
      const files = await api.getVaultFiles(v.vaultId, null);
      files.forEach(f => fileOptions.push({ ...f, vaultName: v.name }));
    } catch { /* skip non-viewable */ }
  }

  if (fileOptions.length === 0) {
    showToast("No shareable files available in your permitted vaults.", "warn");
    return;
  }

  openModal({
    title: "Create Temporary Share Link",
    bodyHtml: `
      <div class="form-group">
        <label class="form-label" for="cs-file">Select Document</label>
        <select id="cs-file" class="form-select">
          ${fileOptions.map(f => `<option value="${f.fileId}" ${f.fileId === preFileId ? "selected" : ""}>${esc(f.fileName)} (${esc(f.vaultName)})</option>`).join("")}
        </select>
      </div>
      <div class="grid-2">
        <div class="form-group">
          <label class="form-label" for="cs-duration">Duration (Minutes)</label>
          <input id="cs-duration" type="number" min="1" max="10080" class="form-control" value="10" />
        </div>
        <div class="form-group">
          <label class="form-label" for="cs-maxviews">Max Views</label>
          <input id="cs-maxviews" type="number" min="1" max="100" class="form-control" value="1" />
        </div>
      </div>
      <div class="alert alert-info" style="margin-bottom:0;">
        <span>Creating a share link triggers a fresh <strong>SENSITIVE_ACTION</strong> Step-Up OTP challenge.</span>
      </div>
    `,
    footerHtml: `
      <button type="button" class="btn-link-cancel" id="cs-cancel">Cancel</button>
      <button type="button" class="btn btn-primary" id="cs-submit">Continue to OTP Verification</button>
    `,
    onMount: () => {
      document.getElementById("cs-cancel")?.addEventListener("click", closeModal);
      document.getElementById("cs-submit")?.addEventListener("click", async () => {
        const fileId = Number(document.getElementById("cs-file").value);
        const durationMinutes = Number(document.getElementById("cs-duration").value);
        const maxViews = Number(document.getElementById("cs-maxviews").value);
        closeModal();
        try {
          const otp = await promptStepUpOtpModal(
            "Verify 6-digit OTP to generate a temporary CSPRNG share token.",
            () => api.sendOtp("SENSITIVE_ACTION")
          );
          const created = await api.createShareLink({ fileId, durationMinutes, maxViews, stepUpOtp: otp });
          openModal({
            title: "Share Link Created (One-Time Raw Token)",
            bodyHtml: `
              <div class="alert alert-success"><span>Token generated &amp; hashed (SHA-256) in ShareLinks. Copy the raw token now:</span></div>
              <div class="form-group">
                <label class="form-label">Raw Share Token</label>
                <input class="form-control mono" readonly value="${esc(created.rawToken)}" />
              </div>
            `,
            footerHtml: `
              <button type="button" class="btn btn-secondary" id="cs-open-portal">Preview Shared Portal</button>
              <button type="button" class="btn btn-primary" id="cs-done">Done</button>
            `,
            onMount: () => {
              document.getElementById("cs-done")?.addEventListener("click", closeModal);
              document.getElementById("cs-open-portal")?.addEventListener("click", () => {
                closeModal();
                navigateTo("pages/sharing/shared-access.html", { token: created.rawToken });
              });
            }
          });
          await onDone();
        } catch (err) {
          showToast(err.message, "danger");
        }
      });
    }
  });
}

function openShareDetailsModal(link) {
  openModal({
    title: `Share Link #${link.linkId} Details`,
    bodyHtml: `
      <div style="display:grid; gap:8px; font-size:13px;">
        <div><span class="text-muted">File:</span> <strong>${esc(link.fileName)}</strong></div>
        <div><span class="text-muted">Vault:</span> ${esc(link.vaultName)}</div>
        <div><span class="text-muted">Status:</span> ${statusBadge(link.computedStatus)}</div>
        <div><span class="text-muted">Views Used:</span> ${link.viewsUsed} / ${link.maxViews} (${link.viewsRemaining} remaining)</div>
        <div><span class="text-muted">Created:</span> ${formatUtc(link.createdAt)}</div>
        <div><span class="text-muted">Expires:</span> ${formatUtc(link.expiresAt)}</div>
        <div><span class="text-muted">Share Token:</span> <code class="mono">${esc(link.rawToken || "Hashed in storage (shown once on creation)")}</code></div>
      </div>
    `,
    footerHtml: `<button type="button" class="btn btn-primary" id="sld-close">Close</button>`,
    onMount: () => document.getElementById("sld-close")?.addEventListener("click", closeModal)
  });
}
