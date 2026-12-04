import { initProtectedPage } from "../app.js";
import { api } from "../api.js";
import { hasPermission } from "../auth.js";
import { navigateTo } from "../router.js";
import {
  esc,
  statusBadge,
  formatUtc,
  showToast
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
        <div class="setting-row">
          <div class="setting-info"><div class="setting-title">Email Address</div><div class="setting-desc">Normalized unique login identifier</div></div>
          <span class="mono">${esc(user.email)}</span>
        </div>
        <div class="setting-row">
          <div class="setting-info"><div class="setting-title">Assigned Role</div><div class="setting-desc">Enforced by RolePermissions &amp; UserFactory</div></div>
          <span class="badge badge-info">${esc(user.roleName)}</span>
        </div>
        <div class="setting-row">
          <div class="setting-info"><div class="setting-title">API Connection Mode</div><div class="setting-desc">Switch between Prototype localStorage Mock and Live ASP.NET Core <code>Fortress.Api</code></div></div>
          <div style="display:flex; gap:8px; align-items:center;">
            <input id="st-api-url" class="form-control" style="max-width:210px;" value="${esc(api.getApiConfig().baseUrl)}" />
            <select id="st-api-mode" class="form-select" style="max-width:130px;">
              <option value="mock" ${api.getApiConfig().mode==="mock"?"selected":""}>Mock Demo</option>
              <option value="live" ${api.getApiConfig().mode==="live"?"selected":""}>Live API</option>
            </select>
            <button type="button" class="btn btn-primary btn-sm" id="st-save-api">Apply</button>
          </div>
        </div>
        <div class="setting-row">
          <div class="setting-info"><div class="setting-title">Prototype Demo Store</div><div class="setting-desc">Restore initial 18-table sample records</div></div>
          <button type="button" class="btn btn-secondary btn-sm" id="st-reset-demo">Reset Demo Data</button>
        </div>
      `;
    } else if (activeTab === "security") {
      paneHtml = `
        <h2 style="font-size:18px; font-weight:700; margin-bottom:14px;">Security Settings</h2>
        <div class="setting-row">
          <div class="setting-info">
            <div class="setting-title">Account Password</div>
            <div class="setting-desc">Protected via PBKDF2-HMAC-SHA512 (100,000 iterations). Reset requires a RESET OTP.</div>
          </div>
          <button type="button" class="btn btn-secondary" id="st-pw-reset">Reset Password (OTP)</button>
        </div>
        <div class="setting-row">
          <div class="setting-info">
            <div class="setting-title">Two-Factor Authentication (Email OTP)</div>
            <div class="setting-desc">Mandatory 6-digit CSPRNG OTP on Login, Registration, and Top Secret / Share actions.</div>
          </div>
          <span class="badge badge-success">Always Enforced</span>
        </div>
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
      const m = document.getElementById("st-api-mode").value;
      const u = document.getElementById("st-api-url").value.trim();
      api.setApiMode(m, u || null);
      showToast(`API mode set to ${m === "live" ? "Live ASP.NET Core API" : "Mock Prototype"}. Please sign in cleanly for the active mode.`, "info");
    });

    document.getElementById("st-reset-demo")?.addEventListener("click", async () => {
      await api.resetDemoData();
      showToast("Demo data restored.", "success");
      navigateTo("index.html");
    });

    document.getElementById("st-pw-reset")?.addEventListener("click", () => navigateTo("pages/auth/password-reset.html"));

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
