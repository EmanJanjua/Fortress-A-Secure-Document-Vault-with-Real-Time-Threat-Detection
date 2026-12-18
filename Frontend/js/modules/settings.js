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
  bindPasswordToggles
} from "../ui.js";

const page = document.body.dataset.settingsPage;

document.addEventListener("DOMContentLoaded", () => {
  if (page === "notifications") {
    initProtectedPage({
      title: "Notifications Center",
      subtitle: "Security alerts, OTP delivery logs & guest invitation dispatches",
      activeMenuKey: "notifications",
      onReady: () => renderNotificationsPage()
    });
  } else if (page === "settings") {
    initProtectedPage({
      title: "Settings",
      subtitle: "Profile, security preferences, active sessions & system configuration",
      activeMenuKey: "settings",
      onReady: user => renderSettingsPage(user)
    });
  }
});

async function renderNotificationsPage() {
  const root = document.getElementById("settings-root");
  const list = await api.getNotifications();
  let statusFilter = "";
  let search = "";

  function draw() {
    const filtered = list.filter(n => {
      const q = search.toLowerCase();
      return (!q || n.email.toLowerCase().includes(q) || (n.subject || "").toLowerCase().includes(q)) &&
        (!statusFilter || n.status === statusFilter);
    });

    root.innerHTML = `
      <div class="page-toolbar">
        <div class="toolbar-filters">
          <input id="nf-search" class="form-control" style="width:240px;" placeholder="Search email or subject..." value="${esc(search)}" />
          <select id="nf-status" class="form-select" style="width:165px;">
            <option value="">All Statuses</option>
            <option value="Sent" ${statusFilter==="Sent"?"selected":""}>Sent</option>
            <option value="Pending" ${statusFilter==="Pending"?"selected":""}>Pending</option>
            <option value="Failed" ${statusFilter==="Failed"?"selected":""}>Failed</option>
          </select>
        </div>
      </div>

      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>ID</th>
              <th>Type</th>
              <th>Recipient</th>
              <th>Subject</th>
              <th>Status</th>
              <th>Created At</th>
            </tr>
          </thead>
          <tbody>
            ${filtered.length === 0 ? `<tr><td colspan="6" style="text-align:center; padding:26px;">No notifications recorded.</td></tr>` : filtered.map(n => `
              <tr>
                <td class="mono">#${n.notificationId}</td>
                <td><span class="badge badge-info">${esc(n.notificationType)}</span></td>
                <td>${esc(n.email)}</td>
                <td>${esc(n.subject || "")}</td>
                <td>${statusBadge(n.status)}</td>
                <td class="text-muted">${formatUtc(n.createdAt)}</td>
              </tr>
            `).join("")}
          </tbody>
        </table>
      </div>
    `;

    document.getElementById("nf-search")?.addEventListener("input", e => { search = e.target.value; draw(); });
    document.getElementById("nf-status")?.addEventListener("change", e => { statusFilter = e.target.value; draw(); });
  }

  draw();
}

async function renderSettingsPage(user) {
  const root = document.getElementById("settings-root");
  const isSuperUser = hasPermission(user, "USER_MANAGE");
  const isSystemAccount = Boolean(user.isSystemAccount);
  let activeTab = "profile"; // profile | security | sessions | system
  let sessions = await api.getMySessions();
  let sysSettings = isSuperUser ? await api.getSettings() : [];

  function draw() {
    const subTabs = [
      { key: "profile", label: "General & Profile" },
      { key: "security", label: "Security Settings" },
      { key: "sessions", label: "Active Sessions" },
      ...(isSuperUser ? [{ key: "system", label: "System Configuration" }] : [])
    ];

    let paneHtml = "";
    if (activeTab === "profile") {
      paneHtml = `
        <h2 style="font-size:18px; font-weight:700; margin-bottom:14px;">General &amp; Profile</h2>
        <div class="setting-row">
          <div class="setting-info">
            <div class="setting-title">Display Name</div>
            <div class="setting-desc">Update your profile full name in dbo.Users</div>
          </div>
          <div style="display:flex; gap:8px; align-items:center;">
            <input id="st-fullname" class="form-control" style="width:230px;" value="${esc(user.fullName)}" />
            <button type="button" class="btn btn-primary btn-sm" id="st-save-name">Save</button>
          </div>
        </div>
        ${isSystemAccount ? `
          <div class="setting-row">
            <div class="setting-info"><div class="setting-title">Protected System ID</div><div class="setting-desc">Unique non-email login identifier for Super User sign-in</div></div>
            <span class="badge badge-info mono">${esc(user.systemId || "SYS-ADMIN-001")}</span>
          </div>
        ` : ""}
        <div class="setting-row">
          <div class="setting-info"><div class="setting-title">${isSystemAccount ? "System Notification Address" : "Email Address"}</div><div class="setting-desc">${isSystemAccount ? "Internal identifier (Email OTP sign-in is disabled for System ID accounts)" : "Normalized unique login identifier"}</div></div>
          <span class="mono">${esc(user.email)}</span>
        </div>
        <div class="setting-row">
          <div class="setting-info"><div class="setting-title">Assigned Role</div><div class="setting-desc">Enforced by RolePermissions &amp; UserFactory</div></div>
          <span class="badge badge-info">${esc(user.roleName)}</span>
        </div>
        <div class="setting-row">
          <div class="setting-info"><div class="setting-title">Backend API Endpoint</div><div class="setting-desc">Live ASP.NET Core <code>Fortress.Api</code> base URL</div></div>
          <div style="display:flex; gap:8px; align-items:center;">
            <input id="st-api-url" class="form-control" style="max-width:240px;" value="${esc(api.getApiConfig().baseUrl)}" />
            <button type="button" class="btn btn-primary btn-sm" id="st-save-api">Apply</button>
          </div>
        </div>
      `;
    } else if (activeTab === "security") {
      paneHtml = `
        <h2 style="font-size:18px; font-weight:700; margin-bottom:14px;">Security Settings</h2>
        ${isSystemAccount ? `
          <div class="setting-row">
            <div class="setting-info">
              <div class="setting-title">Super User Password</div>
              <div class="setting-desc">Update your password directly using your current password (no Email OTP required).</div>
            </div>
            <button type="button" class="btn btn-primary btn-sm" id="st-su-change-pw">Change Password</button>
          </div>
          <div class="setting-row">
            <div class="setting-info">
              <div class="setting-title">Authentication Method</div>
              <div class="setting-desc">Protected System ID accounts authenticate via unique System ID + PBKDF2 password rather than Email OTP.</div>
            </div>
            <span class="badge badge-info">System ID + Password</span>
          </div>
          <div class="setting-row">
            <div class="setting-info">
              <div class="setting-title">Forgotten Password Recovery</div>
              <div class="setting-desc">Public Email OTP reset is disabled for System ID accounts to prevent remote takeover. If locked out, recovery must be performed on the host/DBA server.</div>
            </div>
            <span class="badge badge-neutral">Host / DBA Only</span>
          </div>
        ` : `
          <div class="setting-row">
            <div class="setting-info">
              <div class="setting-title">Account Password</div>
              <div class="setting-desc">Resetting your password requires email verification via a one-time code.</div>
            </div>
            <button type="button" class="btn btn-secondary" id="st-pw-reset">Reset Password (OTP)</button>
          </div>
          <div class="setting-row">
            <div class="setting-info">
              <div class="setting-title">Two-Factor Authentication (Email OTP)</div>
              <div class="setting-desc">6-digit email verification code required on Sign In, Registration, and sensitive vault actions.</div>
            </div>
            <span class="badge badge-success">Always Enforced</span>
          </div>
        `}
        <div class="setting-row">
          <div class="setting-info">
            <div class="setting-title">Threat Score &amp; Lockout Policy</div>
            <div class="setting-desc">Current score: <strong>${user.threatScore}/100</strong>. Cooldown: 5 failed logins &bull; Suspicious: 40 pts &bull; Critical Auto-Lock: 70 pts.</div>
          </div>
          ${statusBadge(user.status)}
        </div>
      `;
    } else if (activeTab === "sessions") {
      paneHtml = `
        <h2 style="font-size:18px; font-weight:700; margin-bottom:14px;">Active User Sessions</h2>
        <p class="form-hint" style="margin-bottom:14px;">Backed by <code>dbo.UserSessions</code>. Locking an account revokes all sessions automatically.</p>
        ${sessions.length === 0 ? `<div class="empty-state">No sessions found.</div>` : sessions.map(s => `
          <div class="setting-row">
            <div class="setting-info">
              <div class="setting-title">${esc(s.deviceName || "Browser Session")} ${s.isRevoked ? statusBadge("Revoked") : statusBadge("Active")}</div>
              <div class="setting-desc">Created: ${formatUtc(s.createdAt)} &bull; Expires: ${formatUtc(s.expiresAt)}</div>
            </div>
            ${!s.isRevoked ? `<button type="button" class="btn btn-secondary btn-sm" data-revoke-sess="${esc(s.sessionId)}">Revoke</button>` : ""}
          </div>
        `).join("")}
      `;
    } else if (activeTab === "system" && isSuperUser) {
      paneHtml = `
        <h2 style="font-size:18px; font-weight:700; margin-bottom:14px;">System Configuration (<code>dbo.SystemSettings</code>)</h2>
        <p class="form-hint" style="margin-bottom:10px;">Super User only. Thresholds control OTP lifecycles, ThreatEngine limits, and default ShareLink lifetimes.</p>
        ${sysSettings.map(s => `
          <div class="setting-row">
            <div class="setting-info">
              <div class="setting-title mono">${esc(s.settingKey)}</div>
              <div class="setting-desc">${esc(s.description)}</div>
            </div>
            <div style="display:flex; gap:8px; align-items:center;">
              <input id="sys-${esc(s.settingKey)}" class="form-control mono" style="width:100px;" value="${esc(s.settingValue)}" />
              <button type="button" class="btn btn-primary btn-sm" data-save-sys="${esc(s.settingKey)}">Save</button>
            </div>
          </div>
        `).join("")}
      `;
    }

    root.innerHTML = `
      <div class="settings-shell">
        <div class="settings-subnav">
          ${subTabs.map(t => `
            <button type="button" class="settings-subnav-btn ${activeTab===t.key?"active":""}" data-st-tab="${t.key}">
              ${esc(t.label)}
            </button>
          `).join("")}
        </div>
        <div class="settings-content">${paneHtml}</div>
      </div>
    `;

    root.querySelectorAll("[data-st-tab]").forEach(b => b.addEventListener("click", () => { activeTab = b.dataset.stTab; draw(); }));

    document.getElementById("st-save-name")?.addEventListener("click", async () => {
      try {
        const val = document.getElementById("st-fullname").value;
        await api.updateMyProfile(val);
        user.fullName = val.trim();
        showToast("Profile updated.", "success");
      } catch (err) {
        showToast(err.message, "danger");
      }
    });

    document.getElementById("st-save-api")?.addEventListener("click", () => {
      const u = document.getElementById("st-api-url").value.trim();
      api.setApiMode("live", u || null);
      showToast("Live API URL updated.", "info");
    });

    document.getElementById("st-pw-reset")?.addEventListener("click", () => navigateTo("pages/auth/password-reset.html"));
    document.getElementById("st-su-change-pw")?.addEventListener("click", () => openSuperUserChangePasswordModal(user));

    root.querySelectorAll("[data-revoke-sess]").forEach(b => b.addEventListener("click", async () => {
      await api.revokeSession(b.dataset.revokeSess);
      sessions = await api.getMySessions();
      showToast("Session revoked.", "warn");
      draw();
    }));

    root.querySelectorAll("[data-save-sys]").forEach(b => b.addEventListener("click", async () => {
      const key = b.dataset.saveSys;
      const val = document.getElementById(`sys-${key}`).value;
      try {
        await api.updateSetting(key, val);
        sysSettings = await api.getSettings();
        showToast(`${key} updated to ${val}.`, "success");
      } catch (err) {
        showToast(err.message, "danger");
      }
    }));
  }

  draw();
}

function openSuperUserChangePasswordModal(user) {
  openModal({
    title: "Change Super User Password",
    maxWidth: "460px",
    bodyHtml: `
      <form id="su-settings-pw-form" autocomplete="off" novalidate>
        <div class="alert alert-info" style="margin-bottom:12px;">
          <span>Updating password for protected System ID <strong class="mono">${esc(user.systemId || "SYS-ADMIN-001")}</strong>. No Email OTP required.</span>
        </div>
        <div class="form-group">
          <label class="form-label" for="su-st-cur">Current Password</label>
          <div class="input-with-action">
            <input id="su-st-cur" type="password" autocomplete="current-password" class="form-control" placeholder="Enter current password" required />
            <button type="button" class="input-eye-btn" data-toggle-password="su-st-cur" aria-label="Toggle current password visibility"></button>
          </div>
        </div>
        <div class="form-group">
          <label class="form-label" for="su-st-new">New Password (&ge; 8 chars)</label>
          <div class="input-with-action">
            <input id="su-st-new" type="password" autocomplete="new-password" class="form-control" placeholder="Enter new strong password" required />
            <button type="button" class="input-eye-btn" data-toggle-password="su-st-new" aria-label="Toggle new password visibility"></button>
          </div>
        </div>
        <div class="form-group">
          <label class="form-label" for="su-st-confirm">Confirm New Password</label>
          <div class="input-with-action">
            <input id="su-st-confirm" type="password" autocomplete="new-password" class="form-control" placeholder="Re-enter new password" required />
            <button type="button" class="input-eye-btn" data-toggle-password="su-st-confirm" aria-label="Toggle confirm password visibility"></button>
          </div>
        </div>
      </form>
    `,
    footerHtml: `
      <button type="button" class="btn-link-cancel" id="su-st-cancel">Cancel</button>
      <button type="button" class="btn btn-primary" id="su-st-save">Update Password</button>
    `,
    onMount: backdrop => {
      bindPasswordToggles(backdrop);
      document.getElementById("su-st-cancel")?.addEventListener("click", closeModal);
      document.getElementById("su-st-save")?.addEventListener("click", async () => {
        const cur = document.getElementById("su-st-cur")?.value || "";
        const next = document.getElementById("su-st-new")?.value || "";
        const conf = document.getElementById("su-st-confirm")?.value || "";

        if (!cur) {
          showToast("Please enter your current password.", "warn");
          return;
        }
        if (next.length < 8) {
          showToast("New password must be at least 8 characters long.", "warn");
          return;
        }
        if (next !== conf) {
          showToast("New password and confirmation do not match.", "warn");
          return;
        }
        if (cur === next) {
          showToast("New password must differ from your current password.", "warn");
          return;
        }

        try {
          await api.changePassword(cur, next);
          closeModal();
          showToast("Super User password updated securely.", "success");
        } catch (err) {
          showToast(err.message, "danger");
        }
      });
    }
  });
}
