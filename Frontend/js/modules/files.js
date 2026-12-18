import { initProtectedPage } from "../app.js";
import { api } from "../api.js";
import { navigateTo, getQueryParam } from "../router.js";
import {
  esc,
  classificationBadge,
  statusBadge,
  formatBytes,
  formatUtc,
  showToast,
  openModal,
  closeModal,
  confirmDialog,
  promptStepUpOtpModal
} from "../ui.js";

const page = document.body.dataset.filesPage;

document.addEventListener("DOMContentLoaded", () => {
  if (page === "explorer") {
    initProtectedPage({
      title: "File Explorer",
      subtitle: "Browse, upload, download, and manage vault documents",
      activeMenuKey: "files",
      allowedRoles: [1, 3, 4, 5],
      onReady: user => renderFileExplorer(user)
    });
  } else if (page === "details") {
    initProtectedPage({
      title: "File Details & Integrity",
      subtitle: "SHA-256 verification, metadata, sharing, and version navigation",
      activeMenuKey: "files",
      backFallback: "pages/files/file-explorer.html",
      allowedRoles: [1, 3, 4, 5],
      onReady: user => renderFileDetails(user)
    });
  } else if (page === "versions") {
    initProtectedPage({
      title: "File Version History",
      subtitle: "Inspect immutable document versions and upload new revisions",
      activeMenuKey: "files",
      backFallback: "pages/files/file-explorer.html",
      allowedRoles: [1, 3, 4, 5],
      onReady: user => renderFileVersions(user)
    });
  }
});

const topSecretOtpCache = new Map();

async function fetchWithStepUp(vaultId, fn) {
  try {
    return await fn(topSecretOtpCache.get(Number(vaultId)) || null);
  } catch (err) {
    if (err.status === 403 && err.details?.requiresStepUpOtp) {
      const otp = await promptStepUpOtpModal(
        `Vault #${vaultId} is classified Top Secret. Enter your SENSITIVE_ACTION OTP to unlock contents.`,
        () => api.sendOtp("SENSITIVE_ACTION")
      );
      topSecretOtpCache.set(Number(vaultId), otp);
      return await fn(otp);
    }
    throw err;
  }
}

async function renderFileExplorer(user) {
  const root = document.getElementById("files-root");
  const vaults = await api.getVaults();
  if (vaults.length === 0) {
    root.innerHTML = `<div class="empty-state">No vaults are currently assigned to your account.</div>`;
    return;
  }

  let selectedVaultId = Number(getQueryParam("vaultId")) || vaults[0].vaultId;
  if (!vaults.some(v => v.vaultId === selectedVaultId)) selectedVaultId = vaults[0].vaultId;
  let search = "";
  let sortCol = "uploadedAt";
  let sortAsc = false;

  async function draw() {
    const vaultInfo = await api.getVaultById(selectedVaultId);
    let files = [];
    let accessError = null;
    try {
      files = await fetchWithStepUp(selectedVaultId, otp => api.getVaultFiles(selectedVaultId, otp));
    } catch (err) {
      accessError = err.message;
    }

    const filtered = files
      .filter(f => !search || f.fileName.toLowerCase().includes(search.toLowerCase()))
      .sort((a, b) => {
        const va = a[sortCol], vb = b[sortCol];
        const cmp = typeof va === "number" ? va - vb : String(va).localeCompare(String(vb));
        return sortAsc ? cmp : -cmp;
      });

    root.innerHTML = `
      <div class="page-toolbar">
        <div class="toolbar-filters">
          <select id="fe-vault-select" class="form-select" style="width:270px;">
            ${vaults.map(v => `<option value="${v.vaultId}" ${v.vaultId === selectedVaultId ? "selected" : ""}>${esc(v.name)}</option>`).join("")}
          </select>
          ${classificationBadge(vaultInfo.classification)}
          <input id="fe-search" class="form-control" style="width:220px;" placeholder="Filter filenames..." value="${esc(search)}" />
        </div>
        ${vaultInfo.myAccess.canUpload ? `<button type="button" class="btn btn-primary" id="fe-upload-btn">+ Upload File</button>` : ""}
      </div>

      ${accessError ? `<div class="alert alert-warn"><span>${esc(accessError)}</span></div>` : `
        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th class="sortable" data-sort="fileName">File Name</th>
                <th>Type</th>
                <th class="sortable" data-sort="sizeBytes">Size</th>
                <th>Versions</th>
                <th>SHA-256 (Prefix)</th>
                <th class="sortable" data-sort="uploadedAt">Uploaded</th>
                <th>Status</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              ${filtered.length === 0 ? `<tr><td colspan="8" style="text-align:center; padding:26px;">No documents in this vault.</td></tr>` : filtered.map(f => `
                <tr>
                  <td><strong>${esc(f.fileName)}</strong><div class="form-hint">By ${esc(f.uploadedByName)}</div></td>
                  <td class="mono">${esc(f.extension)}</td>
                  <td>${formatBytes(f.sizeBytes)}</td>
                  <td><span class="badge badge-info">v${f.versionCount ?? 1}</span></td>
                  <td class="mono">${esc((f.fileHashHex || "").slice(0, 12))}...</td>
                  <td class="text-muted">${formatUtc(f.uploadedAt)}</td>
                  <td>${statusBadge(f.status)}</td>
                  <td>
                    <div class="table-actions">
                      <button type="button" class="btn btn-ghost btn-sm" data-file-details="${f.fileId}">Details</button>
                      ${vaultInfo.myAccess.canDownload ? `<button type="button" class="btn btn-secondary btn-sm" data-file-dl="${f.fileId}">Download</button>` : ""}
                      ${user.roleId !== 5 ? `<button type="button" class="btn btn-ghost btn-sm" data-file-vers="${f.fileId}">Versions</button>` : ""}
                    </div>
                  </td>
                </tr>
              `).join("")}
            </tbody>
          </table>
        </div>
      `}
    `;

    document.getElementById("fe-vault-select")?.addEventListener("change", e => { selectedVaultId = Number(e.target.value); draw(); });
    document.getElementById("fe-search")?.addEventListener("input", e => { search = e.target.value; draw(); });
    document.getElementById("fe-upload-btn")?.addEventListener("click", () => openUploadModal(selectedVaultId, null, draw));

    root.querySelectorAll("[data-sort]").forEach(th => th.addEventListener("click", () => {
      const col = th.dataset.sort;
      if (sortCol === col) sortAsc = !sortAsc;
      else { sortCol = col; sortAsc = true; }
      draw();
    }));
    root.querySelectorAll("[data-file-details]").forEach(b => b.addEventListener("click", () => navigateTo("pages/files/file-details.html", { fileId: b.dataset.fileDetails })));
    root.querySelectorAll("[data-file-vers]").forEach(b => b.addEventListener("click", () => navigateTo("pages/files/file-versions.html", { fileId: b.dataset.fileVers })));
    root.querySelectorAll("[data-file-dl]").forEach(b => b.addEventListener("click", async () => {
      try {
        const res = await fetchWithStepUp(selectedVaultId, otp => api.downloadFile(b.dataset.fileDl, otp));
        showToast(`Downloaded: ${res.fileName} (${formatBytes(res.sizeBytes)})`, "success");
      } catch (err) {
        showToast(err.message, "danger");
      }
    }));
  }

  await draw();
}

function openUploadModal(vaultId, existingFileId, onDone) {
  const isVersion = Boolean(existingFileId);
  let chosenFile = null;

  openModal({
    title: isVersion ? "Upload New File Version" : "Upload Document to Vault",
    bodyHtml: `
      <div class="dropzone" id="up-dropzone">
        <p style="font-weight:600; margin-bottom:4px;">Drag &amp; drop file here or click to browse</p>
        <p class="form-hint">Allowed: .pdf, .docx, .xlsx, .jpg, .jpeg, .png, .txt &bull; Max 25 MB</p>
        <input type="file" id="up-file-input" class="hidden" />
      </div>
      <div id="up-preview" class="frost-panel hidden" style="margin-top:12px; padding:10px 12px; font-size:12.5px;"></div>
      ${!isVersion ? `
        <div class="form-group" style="margin-top:12px;">
          <label class="form-label" for="up-display-name">Display File Name (or simulate filename)</label>
          <input id="up-display-name" class="form-control" placeholder="e.g. Security_Policy_2026.pdf" />
        </div>
      ` : ""}
    `,
    footerHtml: `
      <button type="button" class="btn-link-cancel" id="up-cancel">Cancel</button>
      <button type="button" class="btn btn-primary" id="up-submit">${isVersion ? "Upload New Version" : "Upload Document"}</button>
    `,
    onMount: () => {
      const dz = document.getElementById("up-dropzone");
      const inp = document.getElementById("up-file-input");
      const preview = document.getElementById("up-preview");

      function handlePicked(file) {
        if (!file) return;
        chosenFile = file;
        preview.innerHTML = `<strong>Selected:</strong> ${esc(file.name)} (${formatBytes(file.size)}) &bull; Magic-byte &amp; SHA-256 check ready`;
        preview.classList.remove("hidden");
        const nameBox = document.getElementById("up-display-name");
        if (nameBox && !nameBox.value) nameBox.value = file.name;
      }

      dz?.addEventListener("click", () => inp?.click());
      inp?.addEventListener("change", () => handlePicked(inp.files[0]));
      dz?.addEventListener("dragover", e => { e.preventDefault(); dz.classList.add("dragover"); });
      dz?.addEventListener("dragleave", () => dz.classList.remove("dragover"));
      dz?.addEventListener("drop", e => {
        e.preventDefault();
        dz.classList.remove("dragover");
        handlePicked(e.dataTransfer.files[0]);
      });

      document.getElementById("up-cancel")?.addEventListener("click", closeModal);
      document.getElementById("up-submit")?.addEventListener("click", async () => {
        try {
          const fileName = (document.getElementById("up-display-name")?.value || chosenFile?.name || "").trim();
          const sizeBytes = chosenFile?.size || 245760;
          if (!fileName) {
            showToast("Choose a file or enter a valid filename with extension (e.g. .pdf).", "warn");
            return;
          }
          if (isVersion) {
            await api.uploadFileVersion(existingFileId, { fileName, sizeBytes, rawFile: chosenFile });
            showToast("New file version uploaded & hashed.", "success");
          } else {
            await api.uploadFile(vaultId, { fileName, sizeBytes, contentType: chosenFile?.type || "application/pdf", rawFile: chosenFile });
            showToast(`Uploaded "${fileName}" with SHA-256 verification.`, "success");
          }
          closeModal();
          await onDone();
        } catch (err) {
          showToast(err.message, "danger");
        }
      });
    }
  });
}

async function renderFileDetails(user) {
  const root = document.getElementById("files-root");
  const fid = Number(getQueryParam("fileId"));
  if (!fid) {
    root.innerHTML = `<div class="empty-state">No file selected. Open a document from File Explorer to inspect its SHA-256 digest.</div>`;
    return;
  }

  let file;
  try {
    file = await api.getFileById(fid, topSecretOtpCache.get(fid) || null);
  } catch (err) {
    if (err.status === 403 && err.details?.requiresStepUpOtp) {
      const otp = await promptStepUpOtpModal("Top Secret file inspection requires Step-Up OTP.", () => api.sendOtp("SENSITIVE_ACTION"));
      file = await api.getFileById(fid, otp);
      if (file?.vaultId) topSecretOtpCache.set(Number(file.vaultId), otp);
    } else {
      throw err;
    }
  }

  const vault = await api.getVaultById(file.vaultId);
  let integrity = null;
  try {
    integrity = await fetchWithStepUp(file.vaultId, otp => api.verifyFileIntegrity(file.fileId, otp));
  } catch (err) {
    integrity = { isIntact: false, status: "Error", message: err?.message || "Could not verify file integrity." };
  }

  function renderView() {
    const intact = Boolean(integrity?.isIntact);
    const statusColor = intact ? "var(--status-success-text)" : "var(--status-danger-text)";
    const statusLabel = intact ? "SHA-256 Verified" : (integrity?.status || "Verification Failed");

    root.innerHTML = `
      <div class="frost-panel-strong" style="margin-bottom:18px;">
        <div class="panel-header">
          <div>
            <h2 style="font-size:19px; font-weight:700;">${esc(file.fileName)}</h2>
            <p class="form-hint">Vault: ${esc(file.vaultName)} &bull; Uploaded by ${esc(file.uploadedByName)} on ${formatUtc(file.uploadedAt)}</p>
          </div>
          <div style="display:flex; gap:8px;">
            ${classificationBadge(file.vaultClassification)}
            ${statusBadge(file.status)}
          </div>
        </div>

        <div class="grid-3" style="margin-bottom:16px;">
          <div class="kpi-card"><span class="kpi-label">File Size</span><span class="kpi-value" style="font-size:18px;">${formatBytes(file.sizeBytes)}</span><span class="kpi-meta">${esc(file.extension)}</span></div>
          <div class="kpi-card"><span class="kpi-label">Current Version</span><span class="kpi-value" style="font-size:18px;">v${file.versions[0]?.versionNumber || 1}</span><span class="kpi-meta">${file.versions.length} total revision(s)</span></div>
          <div class="kpi-card"><span class="kpi-label">Integrity Check</span><span class="kpi-value" style="font-size:16px; color:${statusColor};">${esc(statusLabel)}</span><span class="kpi-meta">${esc(integrity?.message || "Checked against VaultStorage")}</span></div>
        </div>

        <div class="beige-panel" style="margin-bottom:16px;">
          <div class="form-label">Recorded SHA-256 Integrity Digest</div>
          <div class="mono" style="word-break:break-all; margin-top:4px; background:var(--panel-frost); padding:8px 10px; border-radius:6px; border:1px solid var(--border-frost);">${esc(file.fileHashHex)}</div>
          ${integrity?.actualHashHex ? `<div class="form-hint" style="margin-top:6px;">Actual Disk SHA-256: <span class="mono">${esc(integrity.actualHashHex)}</span></div>` : ""}
        </div>

        <div class="table-actions">
          <button type="button" class="btn btn-secondary" id="fd-verify-btn">Verify Integrity Now</button>
          ${vault.myAccess.canDownload ? `<button type="button" class="btn btn-primary" id="fd-dl-btn">Download Document</button>` : ""}
          ${user.roleId !== 5 ? `<button type="button" class="btn btn-secondary" id="fd-ver-btn">Version History</button>` : ""}
          ${vault.myAccess.canShare ? `<button type="button" class="btn btn-secondary" id="fd-share-btn">Share File (OTP)</button>` : ""}
          ${vault.myAccess.canUpload ? `<button type="button" class="btn btn-ghost" id="fd-edit-btn">Edit Metadata</button>` : ""}
          ${vault.myAccess.canUpload ? `<button type="button" class="btn btn-ghost" id="fd-del-btn" style="color:var(--status-danger-text);">Delete File</button>` : ""}
        </div>
      </div>
    `;

    document.getElementById("fd-verify-btn")?.addEventListener("click", async () => {
      try {
        integrity = await fetchWithStepUp(file.vaultId, otp => api.verifyFileIntegrity(file.fileId, otp));
        renderView();
        showToast(integrity.message, integrity.isIntact ? "success" : "danger");
      } catch (err) {
        showToast(err?.message || "Verification failed.", "danger");
      }
    });
    document.getElementById("fd-dl-btn")?.addEventListener("click", async () => {
      try {
        const res = await fetchWithStepUp(file.vaultId, otp => api.downloadFile(file.fileId, otp));
        showToast(`Downloaded: ${res.fileName}`, "success");
      } catch (err) {
        showToast(err.message, "danger");
      }
    });
    document.getElementById("fd-ver-btn")?.addEventListener("click", () => navigateTo("pages/files/file-versions.html", { fileId: file.fileId }));
    document.getElementById("fd-share-btn")?.addEventListener("click", () => navigateTo("pages/sharing/share-links.html", { createForFileId: file.fileId }));
    document.getElementById("fd-edit-btn")?.addEventListener("click", () => openEditFileModal(file, () => renderFileDetails(user)));
    document.getElementById("fd-del-btn")?.addEventListener("click", () => {
      confirmDialog({
        title: "Delete Document",
        message: `Soft-delete "${file.fileName}"? SQL Status will become 'Deleted' and physical vault storage will be cleaned up.`,
        confirmLabel: "Delete File",
        onConfirm: async () => {
          await api.deleteFile(file.fileId);
          showToast("File soft-deleted.", "warn");
          navigateTo("pages/files/file-explorer.html", { vaultId: file.vaultId });
        }
      });
    });
  }

  renderView();
}

function openEditFileModal(file, onDone) {
  openModal({
    title: "Edit File Metadata",
    bodyHtml: `
      <div class="form-group">
        <label class="form-label" for="ef-name">Display File Name</label>
        <input id="ef-name" class="form-control" value="${esc(file.fileName)}" />
        <span class="form-hint">Update document display name via <code>PUT /api/files/{fileId}</code>.</span>
      </div>
    `,
    footerHtml: `
      <button type="button" class="btn-link-cancel" id="ef-cancel">Cancel</button>
      <button type="button" class="btn btn-primary" id="ef-save">Save Changes</button>
    `,
    onMount: () => {
      document.getElementById("ef-cancel")?.addEventListener("click", closeModal);
      document.getElementById("ef-save")?.addEventListener("click", async () => {
        try {
          await api.updateFileMetadata(file.fileId, document.getElementById("ef-name").value);
          closeModal();
          showToast("File metadata updated.", "success");
          await onDone();
        } catch (err) {
          showToast(err.message, "danger");
        }
      });
    }
  });
}

async function renderFileVersions(user) {
  const root = document.getElementById("files-root");
  const fid = Number(getQueryParam("fileId"));
  if (!fid) {
    root.innerHTML = `<div class="empty-state">No file selected. Open a document from File Explorer to view its version history.</div>`;
    return;
  }
  let file;
  try {
    file = await api.getFileById(fid, null);
  } catch (err) {
    if (err.status === 403 && err.details?.requiresStepUpOtp) {
      const otp = await promptStepUpOtpModal("Top Secret version history requires Step-Up OTP.", () => api.sendOtp("SENSITIVE_ACTION"));
      file = await api.getFileById(fid, otp);
      if (file?.vaultId) topSecretOtpCache.set(Number(file.vaultId), otp);
    } else {
      throw err;
    }
  }
  const vault = await api.getVaultById(file.vaultId);

  root.innerHTML = `
    <div class="page-toolbar">
      <div>
        <h2 style="font-size:17px; font-weight:700;">${esc(file.fileName)}</h2>
        <div class="form-hint">Vault: ${esc(file.vaultName)} &bull; ${file.versions.length} stored version(s)</div>
      </div>
      ${vault.myAccess.canUpload ? `<button type="button" class="btn btn-primary" id="fv-upload-btn">+ Upload New Version</button>` : ""}
    </div>

    <div class="table-wrap">
      <table class="data-table">
        <thead>
          <tr>
            <th>Version</th>
            <th>Size</th>
            <th>SHA-256 Digest</th>
            <th>Uploaded At</th>
            <th>Actions</th>
          </tr>
        </thead>
        <tbody>
          ${file.versions.map((v, idx) => `
            <tr>
              <td><strong>v${v.versionNumber}</strong> ${idx === 0 ? `<span class="badge badge-success">Latest</span>` : ""}</td>
              <td>${formatBytes(v.sizeBytes)}</td>
              <td class="mono">${esc(v.fileHashHex)}</td>
              <td class="text-muted">${formatUtc(v.uploadedAt)}</td>
              <td>
                ${vault.myAccess.canDownload ? `<button type="button" class="btn btn-secondary btn-sm" data-ver-dl="${v.versionNumber}">Download v${v.versionNumber}</button>` : "—"}
              </td>
            </tr>
          `).join("")}
        </tbody>
      </table>
    </div>
  `;

  document.getElementById("fv-upload-btn")?.addEventListener("click", () => openUploadModal(file.vaultId, file.fileId, () => renderFileVersions(user)));
  root.querySelectorAll("[data-ver-dl]").forEach(b => b.addEventListener("click", async () => {
    try {
      const res = await fetchWithStepUp(file.vaultId, otp => api.downloadFile(file.fileId, otp, b.dataset.verDl));
      showToast(`Downloaded ${res.fileName} v${b.dataset.verDl}.`, "success");
    } catch (err) {
      showToast(err.message, "danger");
    }
  }));
}
