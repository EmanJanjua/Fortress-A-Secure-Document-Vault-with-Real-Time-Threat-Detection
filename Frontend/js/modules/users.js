import { initProtectedPage } from "../app.js";
import { api } from "../api.js";
import { hasPermission } from "../auth.js";
import { navigateTo, getQueryParam } from "../router.js";
import {
  esc,
  statusBadge,
  getThreatLevelMeta,
  formatUtc,
  showToast,
  openModal,
  closeModal,
  promptStepUpOtpModal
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
    const filtered = users.filter(u => {
      const q = search.toLowerCase();
      const name = (u.fullName || "").toLowerCase();
      const email = (u.email || "").toLowerCase();
      const matchQ = !q || name.includes(q) || email.includes(q);
      const matchR = !roleFilter || String(u.roleId) === roleFilter;
      const matchS = !statusFilter || u.status === statusFilter;
      return matchQ && matchR && matchS;
    });

    root.innerHTML = `
      <div class="page-toolbar">
        <div class="toolbar-filters">
          <input id="u-search" class="form-control" style="width:230px;" placeholder="Search name or email..." value="${esc(search)}" />
          <select id="u-role-filter" class="form-select" style="width:165px;">
            <option value="">All Roles</option>
            <option value="1" ${roleFilter === "1" ? "selected" : ""}>Super User</option>
            <option value="2" ${roleFilter === "2" ? "selected" : ""}>Security Admin</option>
            <option value="3" ${roleFilter === "3" ? "selected" : ""}>Vault Manager</option>
            <option value="4" ${roleFilter === "4" ? "selected" : ""}>Member</option>
            <option value="5" ${roleFilter === "5" ? "selected" : ""}>Guest</option>
            <option value="6" ${roleFilter === "6" ? "selected" : ""}>Auditor</option>
          </select>
          <select id="u-status-filter" class="form-select" style="width:175px;">
            <option value="">All Statuses</option>
            <option value="Active" ${statusFilter === "Active" ? "selected" : ""}>Active</option>
            <option value="Locked" ${statusFilter === "Locked" ? "selected" : ""}>Locked</option>
            <option value="PendingVerification" ${statusFilter === "PendingVerification" ? "selected" : ""}>PendingVerification</option>
            <option value="Expired" ${statusFilter === "Expired" ? "selected" : ""}>Expired</option>
            <option value="Disabled" ${statusFilter === "Disabled" ? "selected" : ""}>Disabled</option>
          </select>
        </div>
        ${canCreate ? `<button type="button" class="btn btn-primary" id="btn-create-user">+ Create User</button>` : ""}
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
                    <div class="form-hint">${esc(u.email)}</div>
                  </td>
                  <td><span class="badge badge-info">${esc(u.roleName)}</span></td>
                  <td>${statusBadge(u.status)}</td>
                  <td><span class="badge ${tm.cls}">${u.threatScore}/100</span></td>
                  <td class="text-muted">${formatUtc(u.lastLoginAt)}</td>
                  <td>
                    <div class="table-actions">
                      <button type="button" class="btn btn-ghost btn-sm" data-view-user="${u.userId}">Details</button>
                      ${canCreate ? `<button type="button" class="btn btn-secondary btn-sm" data-edit-user="${u.userId}">Edit</button>` : ""}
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
    root.querySelectorAll("[data-view-user]").forEach(b => b.addEventListener("click", () => navigateTo("pages/users/user-details.html", { userId: b.dataset.viewUser })));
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
      ${existingUser?.isSystemAccount ? `<div class="alert alert-warn"><span>System administrator role and active status cannot be modified.</span></div>` : ""}
      <div class="form-group">
        <label class="form-label" for="m-user-name">Full Name</label>
        <input id="m-user-name" class="form-control" value="${esc(existingUser?.fullName || "")}" required />
      </div>
      ${!isEdit ? `
        <div class="form-group">
          <label class="form-label" for="m-user-email">Email Address</label>
          <input id="m-user-email" type="email" class="form-control" placeholder="name@company.com" required />
        </div>
        <div class="form-group">
          <label class="form-label" for="m-user-pw">Initial Password (&ge; 8 chars)</label>
          <input id="m-user-pw" type="password" class="form-control" placeholder="Minimum 8 characters" value="" required />
        </div>
      ` : ""}
      <div class="form-group">
        <label class="form-label" for="m-user-role">Role</label>
        <select id="m-user-role" class="form-select" ${existingUser?.isSystemAccount ? "disabled" : ""}>
          <option value="1" ${existingUser?.roleId === 1 ? "selected" : ""}>Super User</option>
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
            <option value="Locked" ${existingUser.status === "Locked" ? "selected" : ""}>Locked</option>
            <option value="Frozen" ${existingUser.status === "Frozen" ? "selected" : ""}>Frozen</option>
            <option value="Disabled" ${existingUser.status === "Disabled" ? "selected" : ""}>Disabled</option>
            <option value="PendingVerification" ${existingUser.status === "PendingVerification" ? "selected" : ""}>PendingVerification</option>
          </select>
        </div>
      ` : ""}
    `,
    footerHtml: `
      <button type="button" class="btn-link-cancel" id="m-user-cancel">Cancel</button>
      <button type="button" class="btn btn-primary" id="m-user-save">${isEdit ? "Save Changes" : "Create User"}</button>
    `,
    onMount: () => {
      document.getElementById("m-user-cancel")?.addEventListener("click", closeModal);
      document.getElementById("m-user-save")?.addEventListener("click", async () => {
        try {
          const fullName = document.getElementById("m-user-name").value.trim();
          const roleId = Number(document.getElementById("m-user-role").value);
          if (!isEdit) {
            const email = document.getElementById("m-user-email").value.trim();
            const password = document.getElementById("m-user-pw").value;
            await api.createUser({ fullName, email, password, roleId });
            showToast(`User ${fullName} created.`, "success");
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
