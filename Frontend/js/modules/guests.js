import { initProtectedPage } from "../app.js";
import { api } from "../api.js";
import { hasPermission } from "../auth.js";
import { navigateTo } from "../router.js";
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
    title: "Guest Invitations",
    subtitle: "Invite external reviewers and track temporary guest access",
    activeMenuKey: "guests",
    allowedRoles: [1, 3, 4],
    onReady: user => renderGuests(user)
  });
});

async function renderGuests(user) {
  const root = document.getElementById("guests-root");
  let invites = await api.getGuestInvitations();
  let search = "";
  let statusFilter = "";
  const canInvite = hasPermission(user, "FILE_SHARE");

  async function draw() {
    const filtered = invites.filter(i => {
      const q = search.toLowerCase();
      return (!q || i.guestEmail.toLowerCase().includes(q) || i.fileName.toLowerCase().includes(q)) &&
        (!statusFilter || i.status === statusFilter);
    });

    root.innerHTML = `
      <div class="page-toolbar">
        <div class="toolbar-filters">
          <input id="gi-search" class="form-control" style="width:230px;" placeholder="Search guest email or file..." value="${esc(search)}" />
          <select id="gi-status" class="form-select" style="width:165px;">
            <option value="">All Statuses</option>
            <option value="Pending" ${statusFilter==="Pending"?"selected":""}>Pending</option>
            <option value="Accepted" ${statusFilter==="Accepted"?"selected":""}>Accepted</option>
            <option value="Revoked" ${statusFilter==="Revoked"?"selected":""}>Revoked</option>
          </select>
        </div>
        ${canInvite ? `<button type="button" class="btn btn-primary" id="gi-invite-btn">+ Invite Guest (OTP)</button>` : ""}
      </div>

      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>Guest Email</th>
              <th>Shared File</th>
              <th>Status</th>
              <th>Views</th>
              <th>Expires At</th>
              <th>Accepted At</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            ${filtered.length === 0 ? `<tr><td colspan="7" style="text-align:center; padding:26px;">No guest invitations found.</td></tr>` : filtered.map(i => `
              <tr>
                <td><strong>${esc(i.guestEmail)}</strong></td>
                <td>${esc(i.fileName)}</td>
                <td>${statusBadge(i.status)}</td>
                <td>${i.viewsUsed} / ${i.maxViews}</td>
                <td class="text-muted">${formatUtc(i.expiresAt)}</td>
                <td class="text-muted">${formatUtc(i.acceptedAt)}</td>
                <td>
                  <div class="table-actions">
                    ${i.rawToken ? `<button type="button" class="btn btn-secondary btn-sm" data-gi-open="${esc(i.rawToken)}">Portal Link</button>` : ""}
                    ${i.status !== "Revoked" ? `<button type="button" class="btn btn-ghost btn-sm" data-gi-revoke="${i.invitationId}">Revoke</button>` : ""}
                  </div>
                </td>
              </tr>
            `).join("")}
          </tbody>
        </table>
      </div>
    `;

    document.getElementById("gi-search")?.addEventListener("input", e => { search = e.target.value; draw(); });
    document.getElementById("gi-status")?.addEventListener("change", e => { statusFilter = e.target.value; draw(); });
    document.getElementById("gi-invite-btn")?.addEventListener("click", () => openInviteGuestModal(user, async () => { invites = await api.getGuestInvitations(); draw(); }));
    root.querySelectorAll("[data-gi-open]").forEach(b => b.addEventListener("click", () => navigateTo("pages/sharing/shared-access.html", { token: b.dataset.giOpen })));
    root.querySelectorAll("[data-gi-revoke]").forEach(b => b.addEventListener("click", () => {
      const inv = invites.find(x => x.invitationId === Number(b.dataset.giRevoke));
      confirmDialog({
        title: "Revoke Guest Invitation",
        message: `Revoke invitation for ${inv.guestEmail} and disable its underlying share link?`,
        confirmLabel: "Revoke Invitation",
        onConfirm: async () => {
          await api.revokeGuestInvitation(inv.invitationId);
          showToast(`Invitation for ${inv.guestEmail} revoked.`, "warn");
          invites = await api.getGuestInvitations();
          draw();
        }
      });
    }));
  }

  await draw();
}

async function openInviteGuestModal(user, onDone) {
  const vaults = await api.getVaults();
  const fileOptions = [];
  for (const v of vaults) {
    if (v.classification === "TopSecret" && !user.isSystemAccount) continue;
    try {
      const files = await api.getVaultFiles(v.vaultId, null);
      files.forEach(f => fileOptions.push({ ...f, vaultName: v.name }));
    } catch { /* skip */ }
  }

  if (fileOptions.length === 0) {
    showToast("No shareable files available in your permitted vaults.", "warn");
    return;
  }

  openModal({
    title: "Invite External Guest",
    bodyHtml: `
      <div class="form-group">
        <label class="form-label" for="ig-email">Guest Email Address</label>
        <input id="ig-email" type="email" class="form-control" placeholder="reviewer@partner.org" required />
      </div>
      <div class="form-group">
        <label class="form-label" for="ig-file">Document to Share</label>
        <select id="ig-file" class="form-select">
          ${fileOptions.map(f => `<option value="${f.fileId}">${esc(f.fileName)} (${esc(f.vaultName)})</option>`).join("")}
        </select>
      </div>
      <div class="grid-2">
        <div class="form-group">
          <label class="form-label" for="ig-mins">Expiry (Minutes)</label>
          <input id="ig-mins" type="number" min="5" class="form-control" value="60" />
        </div>
        <div class="form-group">
          <label class="form-label" for="ig-views">Max Views</label>
          <input id="ig-views" type="number" min="1" class="form-control" value="3" />
        </div>
      </div>
    `,
    footerHtml: `
      <button type="button" class="btn-link-cancel" id="ig-cancel">Cancel</button>
      <button type="button" class="btn btn-primary" id="ig-send">Send Invitation (OTP)</button>
    `,
    onMount: () => {
      document.getElementById("ig-cancel")?.addEventListener("click", closeModal);
      document.getElementById("ig-send")?.addEventListener("click", async () => {
        const guestEmail = document.getElementById("ig-email").value.trim();
        const fileId = Number(document.getElementById("ig-file").value);
        const durationMinutes = Number(document.getElementById("ig-mins").value);
        const maxViews = Number(document.getElementById("ig-views").value);
        if (!guestEmail) {
          showToast("Guest email is required.", "warn");
          return;
        }
        closeModal();
        try {
          const otp = await promptStepUpOtpModal(
            `Sending external guest invitation to ${guestEmail} requires Step-Up OTP.`,
            () => api.sendOtp("SENSITIVE_ACTION")
          );
          await api.inviteGuest({ fileId, guestEmail, durationMinutes, maxViews, stepUpOtp: otp });
          showToast(`Invitation sent to ${guestEmail}.`, "success");
          await onDone();
        } catch (err) {
          showToast(err.message, "danger");
        }
      });
    }
  });
}
