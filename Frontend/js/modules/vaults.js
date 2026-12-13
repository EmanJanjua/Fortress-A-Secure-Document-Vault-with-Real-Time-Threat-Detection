import { initProtectedPage } from "../app.js";
import { api } from "../api.js";
import { hasPermission } from "../auth.js";
import { navigateTo, getQueryParam } from "../router.js";
import {
  esc,
  classificationBadge,
  formatBytes,
  formatUtc,
  showToast,
  openModal,
  closeModal,
  confirmDialog
} from "../ui.js";

const page = document.body.dataset.vaultsPage;

document.addEventListener("DOMContentLoaded", () => {
  if (page === "list") {
    initProtectedPage({
      title: "Document Vaults",
      subtitle: "Manage security containers and classifications (Normal, Confidential, Top Secret)",
      activeMenuKey: "vaults",
      allowedRoles: [1, 3, 4, 5],
      onReady: user => renderVaultList(user)
    });
  } else if (page === "details") {
    initProtectedPage({
      title: "Vault Details",
      subtitle: "Classification policy, storage metrics & access navigation",
      activeMenuKey: "vaults",
      backFallback: "pages/vaults/vault-list.html",
      allowedRoles: [1, 3, 4, 5],
      onReady: user => renderVaultDetails(user)
    });
  } else if (page === "access") {
    initProtectedPage({
      title: "Vault Access Delegation",
      subtitle: "Configure per-vault View, Download, Upload, and Share grants",
      activeMenuKey: "vaults",
      backFallback: "pages/vaults/vault-list.html",
      allowedRoles: [1, 3],
      onReady: user => renderVaultAccess(user)
    });
  }
});

async function renderVaultList(user) {
  const root = document.getElementById("vaults-root");
  const canCreate = hasPermission(user, "VAULT_CREATE");
  let vaults = await api.getVaults();
  let search = "";
  let classFilter = "";

  function draw() {
    const filtered = vaults.filter(v => {
      const q = search.toLowerCase();
      const matchQ = !q || v.name.toLowerCase().includes(q) || (v.description || "").toLowerCase().includes(q);
      const matchC = !classFilter || v.classification === classFilter;
      return matchQ && matchC;
    });

    root.innerHTML = `
      <div class="page-toolbar">
        <div class="toolbar-filters">
          <input id="v-search" class="form-control" style="width:240px;" placeholder="Search vaults..." value="${esc(search)}" />
          <select id="v-class-filter" class="form-select" style="width:185px;">
            <option value="">All Classifications</option>
            <option value="Normal" ${classFilter === "Normal" ? "selected" : ""}>Normal</option>
            <option value="Confidential" ${classFilter === "Confidential" ? "selected" : ""}>Confidential</option>
            <option value="TopSecret" ${classFilter === "TopSecret" ? "selected" : ""}>Top Secret</option>
          </select>
        </div>
        ${canCreate ? `<button type="button" class="btn btn-primary" id="btn-create-vault">+ Create Vault</button>` : ""}
      </div>

      ${filtered.length === 0 ? `<div class="empty-state">No accessible vaults match your filters.</div>` : `
        <div class="grid-2">
          ${filtered.map(v => `
            <div class="frost-panel">
              <div class="panel-header">
                <span class="panel-title">${esc(v.name)}</span>
                ${classificationBadge(v.classification)}
              </div>
              <p class="text-muted" style="font-size:13px; min-height:38px; margin-bottom:12px;">${esc(v.description || "No description.")}</p>
              <div class="form-hint" style="margin-bottom:12px;">Owner: ${esc(v.ownerName || "System")} &bull; Created: ${formatUtc(v.createdAt)}</div>
              <div class="table-actions">
                <button type="button" class="btn btn-primary btn-sm" data-open-files="${v.vaultId}">Open Files</button>
                <button type="button" class="btn btn-ghost btn-sm" data-vault-details="${v.vaultId}">Details</button>
                ${(user.isSystemAccount || v.ownerId === user.userId) ? `
                  <button type="button" class="btn btn-secondary btn-sm" data-edit-vault="${v.vaultId}">Edit</button>
                  <button type="button" class="btn btn-ghost btn-sm" data-vault-access="${v.vaultId}">Manage Access</button>
                ` : ""}
              </div>
            </div>
          `).join("")}
        </div>
      `}
    `;

    document.getElementById("v-search")?.addEventListener("input", e => { search = e.target.value; draw(); });
    document.getElementById("v-class-filter")?.addEventListener("change", e => { classFilter = e.target.value; draw(); });
    document.getElementById("btn-create-vault")?.addEventListener("click", () => openVaultFormModal(null, async () => { vaults = await api.getVaults(); draw(); }));
    root.querySelectorAll("[data-open-files]").forEach(b => b.addEventListener("click", () => navigateTo("pages/files/file-explorer.html", { vaultId: b.dataset.openFiles })));
    root.querySelectorAll("[data-vault-details]").forEach(b => b.addEventListener("click", () => navigateTo("pages/vaults/vault-details.html", { vaultId: b.dataset.vaultDetails })));
    root.querySelectorAll("[data-vault-access]").forEach(b => b.addEventListener("click", () => navigateTo("pages/vaults/vault-access.html", { vaultId: b.dataset.vaultAccess })));
    root.querySelectorAll("[data-edit-vault]").forEach(b => b.addEventListener("click", () => {
      const target = vaults.find(x => x.vaultId === Number(b.dataset.editVault));
      openVaultFormModal(target, async () => { vaults = await api.getVaults(); draw(); });
    }));
  }

  draw();
}

function openVaultFormModal(existingVault, onSaved) {
  const isEdit = Boolean(existingVault);
  openModal({
    title: isEdit ? `Edit Vault: ${existingVault.name}` : "Create New Vault",
    bodyHtml: `
      <div class="form-group">
        <label class="form-label" for="m-vault-name">Vault Name</label>
        <input id="m-vault-name" class="form-control" maxlength="100" value="${esc(existingVault?.name || "")}" placeholder="e.g. Executive Strategy" required />
      </div>
      <div class="form-group">
        <label class="form-label" for="m-vault-desc">Description</label>
        <textarea id="m-vault-desc" class="form-textarea" rows="3" maxlength="500" placeholder="Purpose of this secure container...">${esc(existingVault?.description || "")}</textarea>
      </div>
      <div class="form-group">
        <label class="form-label" for="m-vault-class">Security Classification</label>
        <select id="m-vault-class" class="form-select">
          <option value="Normal" ${existingVault?.classification === "Normal" ? "selected" : ""}>Normal (Standard VaultAccess)</option>
          <option value="Confidential" ${existingVault?.classification === "Confidential" ? "selected" : ""}>Confidential (Restricted ACL)</option>
          <option value="TopSecret" ${existingVault?.classification === "TopSecret" ? "selected" : ""}>Top Secret (Requires Step-Up OTP)</option>
        </select>
        <span class="form-hint">Top Secret vaults require fresh 6-digit OTP verification before viewing or downloading.</span>
      </div>
      ${isEdit ? `
        <div style="display:flex; justify-content:space-between; align-items:center; padding:8px 0;">
          <span class="form-label">Vault Active</span>
          <label class="toggle-switch"><input type="checkbox" id="m-vault-active" ${existingVault.isActive ? "checked" : ""} /><span class="toggle-slider"></span></label>
        </div>
      ` : ""}
    `,
    footerHtml: `
      <button type="button" class="btn-link-cancel" id="m-vault-cancel">Cancel</button>
      <button type="button" class="btn btn-primary" id="m-vault-save">Save Changes</button>
    `,
    onMount: () => {
      document.getElementById("m-vault-cancel")?.addEventListener("click", closeModal);
      document.getElementById("m-vault-save")?.addEventListener("click", async () => {
        try {
          const name = document.getElementById("m-vault-name").value.trim();
          const description = document.getElementById("m-vault-desc").value.trim();
          const classification = document.getElementById("m-vault-class").value;
          if (!isEdit) {
            await api.createVault({ name, description, classification });
            showToast(`Vault "${name}" created.`, "success");
          } else {
            const isActive = document.getElementById("m-vault-active").checked;
            await api.updateVault(existingVault.vaultId, { name, description, classification, isActive });
            showToast(`Vault "${name}" updated.`, "success");
          }
          closeModal();
          await onSaved();
        } catch (err) {
          showToast(err.message, "danger");
        }
      });
    }
  });
}

async function renderVaultDetails(user) {
  const root = document.getElementById("vaults-root");
  const vid = Number(getQueryParam("vaultId"));
  if (!vid) {
    root.innerHTML = `<div class="empty-state">No vault selected. Open a vault from Document Vaults to inspect its details.</div>`;
    return;
  }
  const v = await api.getVaultById(vid);
  const canManage = user.isSystemAccount || v.ownerId === user.userId;

  root.innerHTML = `
    <div class="frost-panel-strong" style="margin-bottom:18px;">
      <div class="panel-header">
        <div>
          <h2 style="font-size:19px; font-weight:700;">${esc(v.name)}</h2>
          <p class="form-hint">Vault ID #${v.vaultId} &bull; Owner: ${esc(v.ownerName)} &bull; Created ${formatUtc(v.createdAt)}</p>
        </div>
        ${classificationBadge(v.classification)}
      </div>
      <p style="margin-bottom:16px; font-size:13.5px;">${esc(v.description || "No description provided.")}</p>
      ${v.classification === "TopSecret" ? `<div class="alert alert-warn"><span><strong>Top Secret Policy:</strong> Opening or downloading documents in this vault requires fresh <code>SENSITIVE_ACTION</code> Step-Up OTP verification.</span></div>` : ""}
      <div class="grid-3" style="margin-bottom:16px;">
        <div class="kpi-card"><span class="kpi-label">Active Files</span><span class="kpi-value">${v.fileCount}</span></div>
        <div class="kpi-card"><span class="kpi-label">Total Storage</span><span class="kpi-value">${formatBytes(v.totalSizeBytes)}</span></div>
        <div class="kpi-card"><span class="kpi-label">Your Rights</span><span class="kpi-value" style="font-size:14px;">${Object.entries(v.myAccess).filter(([, val]) => val).map(([k]) => k.replace("can", "")).join(", ") || "None"}</span></div>
      </div>
      <div class="table-actions">
        <button type="button" class="btn btn-primary" id="vd-open-files">Open File Explorer</button>
        ${canManage ? `<button type="button" class="btn btn-secondary" id="vd-manage-access">Manage Vault Access</button>` : ""}
        ${canManage ? `<button type="button" class="btn btn-ghost" id="vd-edit">Edit Vault</button>` : ""}
      </div>
    </div>
  `;

  document.getElementById("vd-open-files")?.addEventListener("click", () => navigateTo("pages/files/file-explorer.html", { vaultId: v.vaultId }));
  document.getElementById("vd-manage-access")?.addEventListener("click", () => navigateTo("pages/vaults/vault-access.html", { vaultId: v.vaultId }));
  document.getElementById("vd-edit")?.addEventListener("click", () => openVaultFormModal(v, () => renderVaultDetails(user)));
}

async function renderVaultAccess(user) {
  const root = document.getElementById("vaults-root");
  const vaults = await api.getVaults();
  let vid = Number(getQueryParam("vaultId")) || (vaults[0]?.vaultId || 1);

  async function draw() {
    const vault = await api.getVaultById(vid);
    const grants = await api.getVaultAccess(vid);
    const users = await api.getUsers();

    root.innerHTML = `
      <div class="page-toolbar">
        <div class="toolbar-filters">
          <label class="form-label" for="va-vault-select">Vault:</label>
          <select id="va-vault-select" class="form-select" style="width:280px;">
            ${vaults.map(v => `<option value="${v.vaultId}" ${v.vaultId === vid ? "selected" : ""}>${esc(v.name)}</option>`).join("")}
          </select>
          ${classificationBadge(vault.classification)}
        </div>
        <button type="button" class="btn btn-primary" id="va-grant-btn">+ Grant Vault Access</button>
      </div>

      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>User</th>
              <th>Role</th>
              <th>View</th>
              <th>Download</th>
              <th>Upload</th>
              <th>Share</th>
              <th>Granted By</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            ${grants.length === 0 ? `<tr><td colspan="8" style="text-align:center; padding:24px;">No explicit VaultAccess grants configured.</td></tr>` : grants.map(g => `
              <tr>
                <td><strong>${esc(g.userName)}</strong><div class="form-hint">${esc(g.userEmail)}</div></td>
                <td><span class="badge badge-info">${esc(g.roleName)}</span></td>
                <td>${g.canView ? `<span class="badge badge-success">Yes</span>` : "—"}</td>
                <td>${g.canDownload ? `<span class="badge badge-success">Yes</span>` : "—"}</td>
                <td>${g.canUpload ? `<span class="badge badge-success">Yes</span>` : "—"}</td>
                <td>${g.canShare ? `<span class="badge badge-success">Yes</span>` : "—"}</td>
                <td class="text-muted">${esc(g.grantedByName)}</td>
                <td>
                  <div class="table-actions">
                    <button type="button" class="btn btn-secondary btn-sm" data-edit-grant="${g.userId}">Edit</button>
                    ${g.userId !== vault.ownerId ? `<button type="button" class="btn btn-ghost btn-sm" data-revoke-grant="${g.userId}">Revoke</button>` : ""}
                  </div>
                </td>
              </tr>
            `).join("")}
          </tbody>
        </table>
      </div>
    `;

    document.getElementById("va-vault-select")?.addEventListener("change", e => { vid = Number(e.target.value); draw(); });
    document.getElementById("va-grant-btn")?.addEventListener("click", () => openGrantModal(vid, users, null, draw));
    root.querySelectorAll("[data-edit-grant]").forEach(b => b.addEventListener("click", () => {
      const grant = grants.find(x => x.userId === Number(b.dataset.editGrant));
      openGrantModal(vid, users, grant, draw);
    }));
    root.querySelectorAll("[data-revoke-grant]").forEach(b => b.addEventListener("click", () => {
      const grant = grants.find(x => x.userId === Number(b.dataset.revokeGrant));
      confirmDialog({
        title: "Revoke Vault Access",
        message: `Remove all access permissions for ${grant.userName} on ${vault.name}?`,
        confirmLabel: "Revoke Access",
        onConfirm: async () => {
          await api.revokeVaultAccess(vid, grant.userId);
          showToast(`Revoked access for ${grant.userName}.`, "warn");
          await draw();
        }
      });
    }));
  }

  await draw();
}

function openGrantModal(vaultId, users, existing, onDone) {
  openModal({
    title: existing ? `Edit Vault Access: ${existing.userName}` : "Grant Vault Access",
    bodyHtml: `
      <div class="form-group">
        <label class="form-label" for="g-user">Target User</label>
        <select id="g-user" class="form-select" ${existing ? "disabled" : ""}>
          ${users.filter(u => !u.isSystemAccount && u.roleId !== 6 && u.roleId !== 2).map(u => `<option value="${u.userId}" ${existing?.userId === u.userId ? "selected" : ""}>${esc(u.fullName)} (${esc(u.email)})</option>`).join("")}
        </select>
      </div>
      ${[
        ["g-view", "Can View Files", existing ? existing.canView : true],
        ["g-dl", "Can Download Files", existing ? existing.canDownload : true],
        ["g-ul", "Can Upload Files", existing ? existing.canUpload : false],
        ["g-sh", "Can Share Files", existing ? existing.canShare : false]
      ].map(([id, label, checked]) => `
        <div style="display:flex; justify-content:space-between; align-items:center; padding:8px 0; border-bottom:1px solid var(--border-subtle);">
          <span class="form-label">${label}</span>
          <label class="toggle-switch"><input type="checkbox" id="${id}" ${checked ? "checked" : ""} /><span class="toggle-slider"></span></label>
        </div>
      `).join("")}
    `,
    footerHtml: `
      <button type="button" class="btn-link-cancel" id="g-cancel">Cancel</button>
      <button type="button" class="btn btn-primary" id="g-save">Save Permissions</button>
    `,
    onMount: () => {
      document.getElementById("g-cancel")?.addEventListener("click", closeModal);
      document.getElementById("g-save")?.addEventListener("click", async () => {
        try {
          await api.grantVaultAccess(vaultId, {
            userId: Number(document.getElementById("g-user").value),
            canView: document.getElementById("g-view").checked,
            canDownload: document.getElementById("g-dl").checked,
            canUpload: document.getElementById("g-ul").checked,
            canShare: document.getElementById("g-sh").checked
          });
          closeModal();
          showToast("VaultAccess permissions saved.", "success");
          await onDone();
        } catch (err) {
          showToast(err.message, "danger");
        }
      });
    }
  });
}
