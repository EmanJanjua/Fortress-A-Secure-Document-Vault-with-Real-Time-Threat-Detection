import { initProtectedPage } from "../app.js";
import { api } from "../api.js";
import { hasPermission, clearSession } from "../auth.js";
import { navigateTo, getQueryParam } from "../router.js";
import {
  esc,
  statusBadge,
  getThreatLevelMeta,
  formatUtc,
  showToast,
  openModal,
  closeModal,
  promptStepUpOtpModal,
  bindPasswordToggles
} from "../ui.js";

const page = document.body.dataset.usersPage;

document.addEventListener("DOMContentLoaded", () => {
  if (page === "list") {
    initProtectedPage({
      title: "User & Account Management",
      subtitle: "Search, inspect, provision, and lock/unlock accounts",
      activeMenuKey: "users",
      allowedRoles: [1, 2],
      onReady: user => renderUserList(user)
    });
  } else if (page === "details") {
    initProtectedPage({
      title: "User Security Profile",
      subtitle: "Role permissions, threat telemetry, login history & sessions",
      activeMenuKey: "users",
      backFallback: "pages/users/user-list.html",
      allowedRoles: [1, 2],
      onReady: user => renderUserDetails(user)
    });
  } else if (page === "roles") {
    initProtectedPage({
      title: "Role & Permission Matrix",
      subtitle: "6 RBAC Roles mapped to 13 system permission codes",
      activeMenuKey: "roles",
      allowedRoles: [1, 2, 6],
      onReady: user => renderRoleMatrix(user)
    });
  }
});

async function renderUserList(actor) {
  const root = document.getElementById("users-root");
  const canCreate = hasPermission(actor, "USER_MANAGE");
  const canLock = hasPermission(actor, "USER_LOCK");
  const canUnlock = hasPermission(actor, "USER_UNLOCK");

  let users = await api.getUsers();
  let search = "";
  let roleFilter = "";
  let statusFilter = "";

  function draw() {
    const pendingApprovals = canCreate
      ? users.filter(u => !u.isSystemAccount && u.status === "PendingApproval")
      : [];

    const filtered = users.filter(u => {
      const q = search.toLowerCase();
      const name = (u.fullName || "").toLowerCase();
      const email = (u.email || "").toLowerCase();
      const sysId = (u.systemId || "").toLowerCase();
      const matchQ = !q || name.includes(q) || email.includes(q) || sysId.includes(q);
      const matchR = !roleFilter || String(u.roleId) === roleFilter;
      const matchS = !statusFilter || u.status === statusFilter;
      return matchQ && matchR && matchS;
    });

    root.innerHTML = `
      ${canCreate && pendingApprovals.length > 0 ? `
        <div class="frost-panel-strong" style="margin-bottom:18px; border-left:4px solid var(--accent-gold, #d97706);">
          <div class="panel-header">
            <div>
              <span class="panel-title">Pending Registration Approvals (${pendingApprovals.length})</span>
              <p class="form-hint">Verified registrations awaiting Super User review, role assignment, and activation.</p>
            </div>
          </div>
          <div class="table-wrap">
            <table class="data-table">
              <thead>
                <tr>
                  <th>Applicant</th>
                  <th>Registered</th>
                  <th>Assigned Role</th>
                  <th>Status</th>
                  <th>Review Actions</th>
                </tr>
              </thead>
              <tbody>
                ${pendingApprovals.map(p => `
                  <tr>
                    <td><strong>${esc(p.fullName)}</strong><div class="form-hint">${esc(p.email)}</div></td>
                    <td class="text-muted">${formatUtc(p.createdAt)}</td>
                    <td><span class="badge badge-info">${esc(p.roleName)}</span></td>
                    <td>${statusBadge(p.status)}</td>
                    <td>
                      <div class="table-actions">
                        <button type="button" class="btn btn-primary btn-sm" data-approve-user="${p.userId}">Approve &amp; Assign Role</button>
                        <button type="button" class="btn btn-ghost btn-sm" style="color:var(--status-danger-text);" data-reject-user="${p.userId}">Reject</button>
                      </div>
                    </td>
                  </tr>
                `).join("")}
              </tbody>
            </table>
          </div>
        </div>
      ` : ""}

      <div class="page-toolbar">
        <div class="toolbar-filters">
          <input id="u-search" type="search" name="fortress-user-filter" autocomplete="off" class="form-control" style="width:230px;" placeholder="Search name, email, or System ID..." value="${esc(search)}" />
          <select id="u-role-filter" class="form-select" style="width:165px;">
            <option value="">All Roles</option>
            <option value="1" ${roleFilter === "1" ? "selected" : ""}>Super User</option>
            <option value="2" ${roleFilter === "2" ? "selected" : ""}>Security Admin</option>
            <option value="3" ${roleFilter === "3" ? "selected" : ""}>Vault Manager</option>
            <option value="4" ${roleFilter === "4" ? "selected" : ""}>Member</option>
            <option value="5" ${roleFilter === "5" ? "selected" : ""}>Guest</option>
            <option value="6" ${roleFilter === "6" ? "selected" : ""}>Auditor</option>
          </select>
          <select id="u-status-filter" class="form-select" style="width:200px;">
            <option value="">All Statuses</option>
            <option value="Active" ${statusFilter === "Active" ? "selected" : ""}>Active</option>
            <option value="PendingApproval" ${statusFilter === "PendingApproval" ? "selected" : ""}>PendingApproval</option>
            <option value="ApprovedPendingPassword" ${statusFilter === "ApprovedPendingPassword" ? "selected" : ""}>ApprovedPendingPassword</option>
            <option value="PendingVerification" ${statusFilter === "PendingVerification" ? "selected" : ""}>PendingVerification</option>
            <option value="Rejected" ${statusFilter === "Rejected" ? "selected" : ""}>Rejected</option>
            <option value="Locked" ${statusFilter === "Locked" ? "selected" : ""}>Locked</option>
            <option value="Expired" ${statusFilter === "Expired" ? "selected" : ""}>Expired</option>
            <option value="Disabled" ${statusFilter === "Disabled" ? "selected" : ""}>Disabled</option>
          </select>
        </div>
        <div class="table-actions">
          ${actor?.isSystemAccount && actor?.roleId === 1 ? `<button type="button" class="btn btn-secondary" id="btn-replace-superuser">Replace Super User</button>` : ""}
          ${canCreate ? `<button type="button" class="btn btn-primary" id="btn-create-user">+ Create User</button>` : ""}
        </div>
      </div>

      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>User</th>
              <th>Role</th>
              <th>Status</th>
              <th>Threat Score</th>
              <th>Last Login</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            ${filtered.length === 0 ? `<tr><td colspan="6" style="text-align:center; padding:26px;">No matching users found.</td></tr>` : filtered.map(u => {
      const tm = getThreatLevelMeta(u.threatScore);
      return `
                <tr>
                  <td>
                    <strong>${esc(u.fullName)}</strong>
                    ${u.isSystemAccount ? `<span class="badge badge-danger" style="margin-left:6px;">System Protected</span>` : ""}
                    ${u.systemId ? `<span class="badge badge-neutral mono" style="margin-left:4px;">${esc(u.systemId)}</span>` : ""}
                    <div class="form-hint">${esc(u.email)}</div>
                  </td>
                  <td><span class="badge badge-info">${esc(u.roleName)}</span></td>
                  <td>${statusBadge(u.status)}</td>
                  <td><span class="badge ${tm.cls}">${u.threatScore}/100</span></td>
                  <td class="text-muted">${formatUtc(u.lastLoginAt)}</td>
                  <td>
                    <div class="table-actions">
                      <button type="button" class="btn btn-ghost btn-sm" data-view-user="${u.userId}">Details</button>
                      ${canCreate && u.status === "PendingApproval" ? `<button type="button" class="btn btn-primary btn-sm" data-approve-user="${u.userId}">Approve</button>` : ""}
                      ${canCreate && u.status === "PendingApproval" ? `<button type="button" class="btn btn-ghost btn-sm" data-reject-user="${u.userId}">Reject</button>` : ""}
                      ${canCreate ? `<button type="button" class="btn btn-secondary btn-sm" data-edit-user="${u.userId}">Edit</button>` : ""}
                      ${canCreate && !u.isSystemAccount && u.status === "Active" ? `<button type="button" class="btn btn-ghost btn-sm" data-deactivate-user="${u.userId}">Deactivate</button>` : ""}
                      ${canCreate && !u.isSystemAccount && (u.status === "Disabled" || u.status === "Expired") ? `<button type="button" class="btn btn-secondary btn-sm" data-activate-user="${u.userId}">Activate</button>` : ""}
                      ${!u.isSystemAccount && u.status !== "Locked" && canLock ? `<button type="button" class="btn btn-ghost btn-sm" data-lock-user="${u.userId}">Lock</button>` : ""}
                      ${!u.isSystemAccount && u.status === "Locked" && canUnlock ? `<button type="button" class="btn btn-primary btn-sm" data-unlock-user="${u.userId}">Unlock</button>` : ""}
                    </div>
                  </td>
                </tr>
              `;
    }).join("")}
          </tbody>
        </table>
      </div>
    `;

    document.getElementById("u-search")?.addEventListener("input", e => { search = e.target.value; draw(); });
    document.getElementById("u-role-filter")?.addEventListener("change", e => { roleFilter = e.target.value; draw(); });
    document.getElementById("u-status-filter")?.addEventListener("change", e => { statusFilter = e.target.value; draw(); });

    document.getElementById("btn-create-user")?.addEventListener("click", () => openUserFormModal(null, async () => { users = await api.getUsers(); draw(); }));
    document.getElementById("btn-replace-superuser")?.addEventListener("click", () => openReplaceSuperUserModal(actor, users));
    root.querySelectorAll("[data-view-user]").forEach(b => b.addEventListener("click", () => navigateTo("pages/users/user-details.html", { userId: b.dataset.viewUser })));
    root.querySelectorAll("[data-approve-user]").forEach(b => b.addEventListener("click", () => {
      const target = users.find(x => x.userId === Number(b.dataset.approveUser));
      openApproveModal(target, actor, async () => { users = await api.getUsers(); draw(); });
    }));
    root.querySelectorAll("[data-reject-user]").forEach(b => b.addEventListener("click", () => {
      const target = users.find(x => x.userId === Number(b.dataset.rejectUser));
      openRejectModal(target, async () => { users = await api.getUsers(); draw(); });
    }));
    root.querySelectorAll("[data-activate-user]").forEach(b => b.addEventListener("click", async () => {
      try {
        await api.activateUser(Number(b.dataset.activateUser));
        showToast("User account activated.", "success");
        users = await api.getUsers();
        draw();
      } catch (err) { showToast(err.message, "danger"); }
    }));
    root.querySelectorAll("[data-deactivate-user]").forEach(b => b.addEventListener("click", async () => {
      try {
        await api.deactivateUser(Number(b.dataset.deactivateUser));
        showToast("User account deactivated.", "warn");
        users = await api.getUsers();
        draw();
      } catch (err) { showToast(err.message, "danger"); }
    }));
    root.querySelectorAll("[data-edit-user]").forEach(b => b.addEventListener("click", () => {
      const target = users.find(x => x.userId === Number(b.dataset.editUser));
      openUserFormModal(target, async () => { users = await api.getUsers(); draw(); });
    }));
    root.querySelectorAll("[data-lock-user]").forEach(b => b.addEventListener("click", () => {
      const target = users.find(x => x.userId === Number(b.dataset.lockUser));
      openLockModal(target, async () => { users = await api.getUsers(); draw(); });
    }));
    root.querySelectorAll("[data-unlock-user]").forEach(b => b.addEventListener("click", () => {
      const target = users.find(x => x.userId === Number(b.dataset.unlockUser));
      openUnlockModal(target, async () => { users = await api.getUsers(); draw(); });
    }));
  }

  draw();
}

function openUserFormModal(existingUser, onSaved) {
  const isEdit = Boolean(existingUser);
  openModal({
    title: isEdit ? `Edit User: ${existingUser.fullName}` : "Create New User",
    bodyHtml: `
      <form id="create-user-form" autocomplete="off" novalidate>
        ${existingUser?.isSystemAccount ? `<div class="alert alert-warn"><span>System administrator role and active status cannot be modified.</span></div>` : ""}
        <div class="form-group">
          <label class="form-label" for="m-user-name">Full Name</label>
          <input id="m-user-name" name="fortress_cu_fullname" type="text" autocomplete="off" class="form-control" placeholder="Enter full name" value="${esc(existingUser?.fullName || "")}" required />
        </div>
        ${!isEdit ? `
          <div class="form-group">
            <label class="form-label" for="m-user-email">Email Address</label>
            <input id="m-user-email" name="fortress_cu_email" type="email" autocomplete="off" class="form-control" placeholder="name@company.com" value="" required />
          </div>
          <div class="form-group">
            <label class="form-label" for="m-user-pw">Initial Temporary Password (&ge; 8 chars)</label>
            <div class="input-with-action">
              <input id="m-user-pw" name="fortress_cu_temppw" type="password" autocomplete="new-password" class="form-control" placeholder="Separate temporary password (min 8 chars)" value="" required />
              <button type="button" class="input-eye-btn" data-toggle-password="m-user-pw" aria-label="Toggle password visibility"></button>
            </div>
            <span class="form-hint">Must be changed by the user on first login (expires in 24 hours). Never share the Super User password.</span>
          </div>
        ` : ""}
        <div class="form-group">
          <label class="form-label" for="m-user-role">Role</label>
          <select id="m-user-role" class="form-select" ${existingUser?.isSystemAccount ? "disabled" : ""}>
            ${existingUser?.isSystemAccount ? `<option value="1" selected>Super User</option>` : ""}
            <option value="2" ${existingUser?.roleId === 2 ? "selected" : ""}>Security Admin</option>
            <option value="3" ${existingUser?.roleId === 3 ? "selected" : ""}>Vault Manager</option>
            <option value="4" ${!existingUser || existingUser?.roleId === 4 ? "selected" : ""}>Member</option>
            <option value="5" ${existingUser?.roleId === 5 ? "selected" : ""}>Guest</option>
            <option value="6" ${existingUser?.roleId === 6 ? "selected" : ""}>Auditor</option>
          </select>
        </div>
        ${isEdit ? `
          <div class="form-group">
            <label class="form-label" for="m-user-status">Account Status</label>
            <select id="m-user-status" class="form-select" ${existingUser?.isSystemAccount ? "disabled" : ""}>
              <option value="Active" ${existingUser.status === "Active" ? "selected" : ""}>Active</option>
              <option value="PendingApproval" ${existingUser.status === "PendingApproval" ? "selected" : ""}>PendingApproval</option>
              <option value="ApprovedPendingPassword" ${existingUser.status === "ApprovedPendingPassword" ? "selected" : ""}>ApprovedPendingPassword</option>
              <option value="PendingVerification" ${existingUser.status === "PendingVerification" ? "selected" : ""}>PendingVerification</option>
              <option value="Rejected" ${existingUser.status === "Rejected" ? "selected" : ""}>Rejected</option>
              <option value="Locked" ${existingUser.status === "Locked" ? "selected" : ""}>Locked</option>
              <option value="Frozen" ${existingUser.status === "Frozen" ? "selected" : ""}>Frozen</option>
              <option value="Disabled" ${existingUser.status === "Disabled" ? "selected" : ""}>Disabled</option>
            </select>
          </div>
        ` : ""}
      </form>
    `,
    footerHtml: `
      <button type="button" class="btn-link-cancel" id="m-user-cancel">Cancel</button>
      <button type="button" class="btn btn-primary" id="m-user-save">${isEdit ? "Save Changes" : "Create User"}</button>
    `,
    onMount: backdrop => {
      bindPasswordToggles(backdrop);
      if (!isEdit) {
        const nameEl = document.getElementById("m-user-name");
        const emailEl = document.getElementById("m-user-email");
        const pwEl = document.getElementById("m-user-pw");
        if (nameEl) nameEl.value = "";
        if (emailEl) emailEl.value = "";
        if (pwEl) pwEl.value = "";
      }
      document.getElementById("m-user-cancel")?.addEventListener("click", closeModal);
      document.getElementById("m-user-save")?.addEventListener("click", async () => {
        try {
          const fullName = document.getElementById("m-user-name").value.trim();
          const roleId = Number(document.getElementById("m-user-role").value);
          if (!isEdit) {
            const email = document.getElementById("m-user-email").value.trim();
            const password = document.getElementById("m-user-pw").value;
            await api.createUser({ fullName, email, password, roleId });
            showToast(`User ${fullName} created with temporary initial password.`, "success");
          } else {
            const status = document.getElementById("m-user-status").value;
            let stepUpOtp = null;
            if (roleId !== existingUser.roleId) {
              closeModal();
              stepUpOtp = await promptStepUpOtpModal(
                `Changing role for ${existingUser.email} requires Step-Up 2FA.`,
                () => api.sendOtp("SENSITIVE_ACTION")
              );
            }
            await api.updateUser(existingUser.userId, { fullName, roleId, status, expiryDate: existingUser.expiryDate, stepUpOtp });
            showToast(`User ${fullName} updated.`, "success");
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

function openReplaceSuperUserModal(actor, allUsers) {
  const candidates = (allUsers || []).filter(u => !u.isSystemAccount && u.status === "Active");
  openModal({
    title: "Replace Super User / Transfer Control",
    maxWidth: "540px",
    bodyHtml: `
      <form id="replace-su-form" autocomplete="off" novalidate>
        <div class="alert alert-warn" style="margin-bottom:14px;">
          <span>Transferring the Super User role assigns a new <strong>System ID</strong> and <strong>permanent password</strong> to the incoming administrator, removes your Super User privileges, and immediately revokes your active sessions.</span>
        </div>

        <div class="form-group">
          <label class="form-label">Incoming Super User Account</label>
          <div style="display:flex; gap:14px; margin-bottom:8px;">
            <label style="display:inline-flex; align-items:center; gap:6px; font-size:13px;">
              <input type="radio" name="rsu-mode" value="existing" ${candidates.length > 0 ? "checked" : ""} /> Promote Existing User
            </label>
            <label style="display:inline-flex; align-items:center; gap:6px; font-size:13px;">
              <input type="radio" name="rsu-mode" value="new" ${candidates.length === 0 ? "checked" : ""} /> Create New Individual Account
            </label>
          </div>
        </div>

        <div id="rsu-existing-wrap" class="form-group ${candidates.length === 0 ? "hidden" : ""}">
          <label class="form-label" for="rsu-existing-id">Select Existing Active User</label>
          <select id="rsu-existing-id" class="form-select">
            ${candidates.length === 0
              ? `<option value="">No eligible active non-system users available</option>`
              : candidates.map(u => `<option value="${u.userId}">${esc(u.fullName)} (${esc(u.email)}) — ${esc(u.roleName)}</option>`).join("")}
          </select>
        </div>

        <div id="rsu-new-wrap" class="${candidates.length > 0 ? "hidden" : ""}">
          <div class="form-group">
            <label class="form-label" for="rsu-new-name">New Super User Full Name</label>
            <input id="rsu-new-name" name="fortress_rsu_fullname" type="text" autocomplete="off" class="form-control" placeholder="Incoming CEO / System Owner" value="" />
          </div>
          <div class="form-group">
            <label class="form-label" for="rsu-new-email">New Super User Email</label>
            <input id="rsu-new-email" name="fortress_rsu_email" type="email" autocomplete="off" class="form-control" placeholder="new.ceo@company.com" value="" />
          </div>
        </div>

        <div class="form-group">
          <label class="form-label" for="rsu-sysid">New Unique System ID</label>
          <input id="rsu-sysid" name="fortress_rsu_sysid" type="text" autocomplete="off" class="form-control mono" maxlength="64" placeholder="e.g. SYS-ADMIN-002" value="" required />
        </div>

        <div class="form-group">
          <label class="form-label" for="rsu-pw">Incoming Super User Permanent Password (&ge; 8 chars)</label>
          <div class="input-with-action">
            <input id="rsu-pw" name="fortress_rsu_pw" type="password" autocomplete="new-password" class="form-control" placeholder="Incoming Super User enters their own password" value="" required />
            <button type="button" class="input-eye-btn" data-toggle-password="rsu-pw" aria-label="Toggle password"></button>
          </div>
        </div>

        <div class="form-group">
          <label class="form-label" for="rsu-pw-confirm">Confirm Permanent Password</label>
          <div class="input-with-action">
            <input id="rsu-pw-confirm" name="fortress_rsu_confirm" type="password" autocomplete="new-password" class="form-control" placeholder="Re-enter permanent password" value="" required />
            <button type="button" class="input-eye-btn" data-toggle-password="rsu-pw-confirm" aria-label="Toggle confirm password"></button>
          </div>
        </div>

        <div class="form-group">
          <label class="form-label" for="rsu-outgoing-policy">Previous Super User Account (${esc(actor.systemId || actor.email)})</label>
          <select id="rsu-outgoing-policy" class="form-select">
            <option value="disable" selected>Disable Previous Account (Recommended)</option>
            <option value="demote">Demote Previous Account to Member (Read/Standard Access)</option>
          </select>
        </div>
      </form>
    `,
    footerHtml: `
      <button type="button" class="btn-link-cancel" id="rsu-cancel">Cancel</button>
      <button type="button" class="btn btn-primary" id="rsu-confirm">Confirm Super User Replacement</button>
    `,
    onMount: backdrop => {
      bindPasswordToggles(backdrop);
      const radios = backdrop.querySelectorAll('input[name="rsu-mode"]');
      const existingWrap = document.getElementById("rsu-existing-wrap");
      const newWrap = document.getElementById("rsu-new-wrap");
      radios.forEach(r => r.addEventListener("change", () => {
        const mode = backdrop.querySelector('input[name="rsu-mode"]:checked')?.value;
        if (mode === "new") {
          existingWrap?.classList.add("hidden");
          newWrap?.classList.remove("hidden");
        } else {
          newWrap?.classList.add("hidden");
          existingWrap?.classList.remove("hidden");
        }
      }));

      document.getElementById("rsu-cancel")?.addEventListener("click", closeModal);
      document.getElementById("rsu-confirm")?.addEventListener("click", async () => {
        try {
          const mode = backdrop.querySelector('input[name="rsu-mode"]:checked')?.value || "new";
          const newSystemId = document.getElementById("rsu-sysid").value.trim();
          const newPassword = document.getElementById("rsu-pw").value;
          const confirmPw = document.getElementById("rsu-pw-confirm").value;
          const disablePreviousAccount = document.getElementById("rsu-outgoing-policy").value === "disable";

          if (!newSystemId || newPassword.length < 8) {
            showToast("New System ID and permanent password (min 8 chars) are required.", "danger");
            return;
          }
          if (newPassword !== confirmPw) {
            showToast("New passwords do not match.", "danger");
            return;
          }

          let payload;
          if (mode === "existing") {
            const existingUserId = Number(document.getElementById("rsu-existing-id").value);
            if (!existingUserId) {
              showToast("Select an active user or switch to creating a new individual account.", "danger");
              return;
            }
            payload = { existingUserId, newFullName: null, newEmail: null, newSystemId, newPassword, disablePreviousAccount, mustChangePassword: false };
          } else {
            const newFullName = document.getElementById("rsu-new-name").value.trim();
            const newEmail = document.getElementById("rsu-new-email").value.trim();
            if (!newFullName || !newEmail) {
              showToast("Full name and valid email are required for a new Super User account.", "danger");
              return;
            }
            payload = { existingUserId: null, newFullName, newEmail, newSystemId, newPassword, disablePreviousAccount, mustChangePassword: false };
          }

          const res = await api.replaceSuperUser(payload);
          closeModal();
          clearSession();
          showToast(`Super User replaced (${res.newSystemId}). Previous sessions revoked — sign in with new credentials.`, "success");
          navigateTo("pages/auth/superuser-login.html");
        } catch (err) {
          showToast(err.message, "danger");
        }
      });
    }
  });
}

function openApproveModal(target, actor, onDone) {
  openModal({
    title: `Approve & Assign Role: ${target.fullName}`,
    bodyHtml: `
      <p style="margin-bottom:12px;">Approve verified applicant <strong>${esc(target.email)}</strong>, assign their role, and set status to <code>Active</code>.</p>
      <div class="form-group">
        <label class="form-label" for="app-role">Assign Role</label>
        <select id="app-role" class="form-select">
          <option value="4" selected>Member (Standard Vault Access)</option>
          <option value="3">Vault Manager (Manage Vaults &amp; Sharing)</option>
          <option value="2">Security Admin (Threat &amp; Lockout Operations)</option>
          <option value="6">Auditor (Read-Only Compliance &amp; Hash Chain)</option>
          <option value="5">Guest (Restricted Temporary Access)</option>
        </select>
      </div>
    `,
    footerHtml: `
      <button type="button" class="btn-link-cancel" id="app-cancel">Cancel</button>
      <button type="button" class="btn btn-primary" id="app-confirm">Approve &amp; Activate</button>
    `,
    onMount: () => {
      document.getElementById("app-cancel")?.addEventListener("click", closeModal);
      document.getElementById("app-confirm")?.addEventListener("click", async () => {
        try {
          const roleId = Number(document.getElementById("app-role").value);
          let stepUpOtp = null;
          if (!actor?.isSystemAccount) {
            closeModal();
            stepUpOtp = await promptStepUpOtpModal(
              `Approving ${target.email} requires Step-Up 2FA.`,
              () => api.sendOtp("SENSITIVE_ACTION")
            );
          }
          await api.approveUser(target.userId, roleId, stepUpOtp);
          closeModal();
          showToast(`${target.email} approved and activated.`, "success");
          await onDone();
        } catch (err) {
          showToast(err.message, "danger");
        }
      });
    }
  });
}

function openRejectModal(target, onDone) {
  openModal({
    title: `Reject Registration: ${target.fullName}`,
    bodyHtml: `
      <p style="margin-bottom:12px;">Decline access for <strong>${esc(target.email)}</strong> and mark status as <code>Rejected</code>.</p>
      <div class="form-group">
        <label class="form-label" for="rej-reason">Reason</label>
        <input id="rej-reason" class="form-control" value="Unrecognized or unauthorized registration request" />
      </div>
    `,
    footerHtml: `
      <button type="button" class="btn-link-cancel" id="rej-cancel">Cancel</button>
      <button type="button" class="btn btn-primary" id="rej-confirm">Confirm Reject</button>
    `,
    onMount: () => {
      document.getElementById("rej-cancel")?.addEventListener("click", closeModal);
      document.getElementById("rej-confirm")?.addEventListener("click", async () => {
        try {
          const reason = document.getElementById("rej-reason").value.trim();
          await api.rejectUser(target.userId, reason);
          closeModal();
          showToast(`${target.email} registration rejected.`, "warn");
          await onDone();
        } catch (err) {
          showToast(err.message, "danger");
        }
      });
    }
  });
}

export function openLockModal(target, onDone) {
  openModal({
    title: `Lock Account: ${target.fullName}`,
    bodyHtml: `
      <p style="margin-bottom:12px;">Locking <strong>${esc(target.email)}</strong> immediately sets Status to <code>Locked</code> and revokes all active <code>UserSessions</code>.</p>
      <div class="form-group">
        <label class="form-label" for="lock-reason">Lock Reason</label>
        <input id="lock-reason" class="form-control" value="Suspicious activity under security review" />
      </div>
    `,
    footerHtml: `
      <button type="button" class="btn-link-cancel" id="lock-cancel">Cancel</button>
      <button type="button" class="btn btn-primary" id="lock-confirm">Confirm Lock</button>
    `,
    onMount: () => {
      document.getElementById("lock-cancel")?.addEventListener("click", closeModal);
      document.getElementById("lock-confirm")?.addEventListener("click", async () => {
        try {
          await api.lockUser(target.userId, document.getElementById("lock-reason").value.trim());
          closeModal();
          showToast(`${target.email} locked and sessions revoked.`, "warn");
          await onDone();
        } catch (err) {
          showToast(err.message, "danger");
        }
      });
    }
  });
}

export function openUnlockModal(target, onDone) {
  openModal({
    title: `Unlock Account: ${target.fullName}`,
    bodyHtml: `
      <p style="margin-bottom:14px;">Restore <strong>${esc(target.email)}</strong> (current Threat Score: <strong>${target.threatScore}/100</strong>) to <code>Active</code>.</p>
      <div style="display:flex; justify-content:space-between; align-items:center; background:var(--panel-frost); padding:10px 14px; border-radius:8px; border:1px solid var(--border-frost);">
        <div>
          <div style="font-weight:600; font-size:13.5px;">Reset Threat Score to 0</div>
          <div class="form-hint">Recommended when clearing false positives or resolved incidents</div>
        </div>
        <label class="toggle-switch">
          <input type="checkbox" id="unlock-reset-score" checked />
          <span class="toggle-slider"></span>
        </label>
      </div>
    `,
    footerHtml: `
      <button type="button" class="btn-link-cancel" id="unlock-cancel">Cancel</button>
      <button type="button" class="btn btn-primary" id="unlock-confirm">Unlock Account</button>
    `,
    onMount: () => {
      document.getElementById("unlock-cancel")?.addEventListener("click", closeModal);
      document.getElementById("unlock-confirm")?.addEventListener("click", async () => {
        try {
          const reset = document.getElementById("unlock-reset-score").checked;
          await api.unlockUser(target.userId, reset);
          closeModal();
          showToast(`${target.email} unlocked.`, "success");
          await onDone();
        } catch (err) {
          showToast(err.message, "danger");
        }
      });
    }
  });
}

async function renderUserDetails(actor) {
  const root = document.getElementById("users-root");
  const uid = Number(getQueryParam("userId")) || actor.userId;
  const u = await api.getUserById(uid);
  const tm = getThreatLevelMeta(u.threatScore);

  root.innerHTML = `
    <div class="grid-2" style="margin-bottom:18px;">
      <div class="frost-panel">
        <div class="panel-header">
          <span class="panel-title">Account Identity</span>
          ${statusBadge(u.status)}
        </div>
        <div style="display:grid; gap:8px; font-size:13.5px;">
          <div><span class="text-muted">Full Name:</span> <strong>${esc(u.fullName)}</strong></div>
          <div><span class="text-muted">Email:</span> <span class="mono">${esc(u.email)}</span></div>
          <div><span class="text-muted">Role:</span> <span class="badge badge-info">${esc(u.roleName)}</span></div>
          <div><span class="text-muted">System Protected:</span> <strong>${u.isSystemAccount ? "Yes (Super User)" : "No"}</strong></div>
          <div><span class="text-muted">Last Login:</span> ${formatUtc(u.lastLoginAt)}</div>
        </div>
        <div style="margin-top:14px; display:flex; gap:8px; flex-wrap:wrap;">
          ${hasPermission(actor, "USER_MANAGE") ? `<button type="button" class="btn btn-secondary btn-sm" id="ud-edit-btn">Edit User</button>` : ""}
          ${!u.isSystemAccount && u.status !== "Locked" && hasPermission(actor, "USER_LOCK") ? `<button type="button" class="btn btn-primary btn-sm" id="ud-lock-btn">Lock Account</button>` : ""}
          ${!u.isSystemAccount && u.status === "Locked" && hasPermission(actor, "USER_UNLOCK") ? `<button type="button" class="btn btn-primary btn-sm" id="ud-unlock-btn">Unlock Account</button>` : ""}
        </div>
      </div>

      <div class="frost-panel">
        <div class="panel-header">
          <span class="panel-title">Threat Posture</span>
          <span class="badge ${tm.cls}">${u.threatScore}/100 (${esc(tm.label)})</span>
        </div>
        <div class="threat-meter-bar">
          <div class="threat-meter-fill" style="width:${u.threatScore}%; background:${tm.color};"></div>
        </div>
        <p class="form-hint" style="margin-bottom:12px;">Early Warning: 12 pts &bull; Suspicious: 40 pts &bull; Auto-Lock: 70 pts</p>
        <div class="form-label" style="margin-bottom:6px;">Role Permissions (${u.permissions.length})</div>
        <div style="display:flex; flex-wrap:wrap; gap:5px;">
          ${u.permissions.map(p => `<span class="badge badge-neutral mono">${esc(p)}</span>`).join("")}
        </div>
      </div>
    </div>

    <div class="grid-2">
      <div class="beige-panel">
        <div class="panel-header"><span class="panel-title">Recent Threat Events (${u.threatEvents.length})</span></div>
        ${u.threatEvents.length === 0 ? `<div class="empty-state">No threat events recorded.</div>` : u.threatEvents.map(e => `
          <div class="activity-item">
            <div><strong>${esc(e.eventType)}</strong> (+${e.points} pts)<div class="form-hint">${esc(e.description)}</div></div>
            <div class="form-hint">${formatUtc(e.createdAt)}</div>
          </div>
        `).join("")}
      </div>
      <div class="beige-panel">
        <div class="panel-header"><span class="panel-title">Login Attempts (${u.loginAttempts.length})</span></div>
        ${u.loginAttempts.length === 0 ? `<div class="empty-state">No login attempts recorded.</div>` : u.loginAttempts.map(l => `
          <div class="activity-item">
            <div><strong>${l.success ? "Success" : "Failed"}</strong> &bull; ${esc(l.deviceName || "Unknown")}<div class="form-hint">${esc(l.ipAddress || "")}</div></div>
            <div class="form-hint">${formatUtc(l.timestamp)}</div>
          </div>
        `).join("")}
      </div>
    </div>
  `;

  document.getElementById("ud-edit-btn")?.addEventListener("click", () => openUserFormModal(u, () => renderUserDetails(actor)));
  document.getElementById("ud-lock-btn")?.addEventListener("click", () => openLockModal(u, () => renderUserDetails(actor)));
  document.getElementById("ud-unlock-btn")?.addEventListener("click", () => openUnlockModal(u, () => renderUserDetails(actor)));
}

async function renderRoleMatrix() {
  const root = document.getElementById("users-root");
  const { roles, permissions, rolePermissions } = await api.getRoleMatrix();

  root.innerHTML = `
    <div class="grid-3" style="margin-bottom:18px;">
      ${roles.map(r => `
        <div class="frost-panel">
          <div class="panel-header"><span class="panel-title">${esc(r.roleName)}</span><span class="badge badge-info">RoleId: ${r.roleId}</span></div>
          <p class="form-hint">${esc(r.description)}</p>
        </div>
      `).join("")}
    </div>

    <div class="table-wrap">
      <table class="data-table">
        <thead>
          <tr>
            <th>Permission Code</th>
            <th>Description</th>
            ${roles.map(r => `<th style="text-align:center;">${esc(r.roleName)}</th>`).join("")}
          </tr>
        </thead>
        <tbody>
          ${permissions.map(p => `
            <tr>
              <td class="mono"><strong>${esc(p.code)}</strong></td>
              <td class="text-muted">${esc(p.description)}</td>
              ${roles.map(r => {
    const has = (rolePermissions[r.roleId] || []).includes(p.code);
    return `<td style="text-align:center;">${has ? `<span class="badge badge-success">Yes</span>` : `<span class="text-muted">—</span>`}</td>`;
  }).join("")}
            </tr>
          `).join("")}
        </tbody>
      </table>
    </div>
  `;
}
