import { initProtectedPage } from "../app.js";
import { api } from "../api.js";
import { navigateTo } from "../router.js";
import {
  esc,
  classificationBadge,
  statusBadge,
  getThreatLevelMeta,
  formatUtc,
  formatBytes,
  showToast
} from "../ui.js";

const expectedRoleId = Number(document.body.dataset.dashboardRole || 0);

const ROLE_TITLES = {
  1: { title: "Super User Control Center", sub: "Complete system governance, overrides, vaults & cryptographic audit" },
  2: { title: "Security Operations Dashboard", sub: "Real-time threat surveillance, account lockouts & audit review" },
  3: { title: "Vault Custodian Dashboard", sub: "Create vaults, configure classifications & delegate document access" },
  4: { title: "Member Workspace", sub: "Browse authorized vaults, upload documents & manage temporary links" },
  5: { title: "Guest Temporary Portal", sub: "Time-limited read & download access to explicitly shared documents" },
  6: { title: "Compliance & Audit Portal", sub: "Read-only audit log review & cryptographic hash-chain verification" }
};

document.addEventListener("DOMContentLoaded", () => {
  const meta = ROLE_TITLES[expectedRoleId] || { title: "Dashboard", sub: "" };
  initProtectedPage({
    title: meta.title,
    subtitle: meta.sub,
    activeMenuKey: "dashboard",
    allowedRoles: expectedRoleId ? [expectedRoleId] : null,
    onReady: async user => {
      const data = await api.getDashboard(expectedRoleId || null);
      renderDashboardByRole(user, data);
    }
  });
});

function renderDashboardByRole(user, data) {
  const root = document.getElementById("dashboard-root");
  if (!root) return;

  const welcomeBanner = `
    <section class="welcome-banner">
      <div>
        <div style="display:flex; align-items:center; gap:8px; margin-bottom:4px;">
          <span class="badge badge-info">${esc(user.roleName)}</span>
          ${user.isSystemAccount ? `<span class="badge badge-danger">Protected System Account</span>` : ""}
          ${user.roleId === 5 && user.expiryDate ? `<span class="badge badge-warn">Expires: ${formatUtc(user.expiryDate)}</span>` : ""}
        </div>
        <h2 style="font-size:19px; font-weight:700;">Welcome, ${esc(user.fullName)}</h2>
        <p class="text-muted" style="font-size:13px;">${esc(ROLE_TITLES[user.roleId]?.sub || "")}</p>
      </div>
      <div style="text-align:right;">
        <div class="form-hint">Account Status</div>
        <div style="margin-top:3px;">${statusBadge(user.status)}</div>
      </div>
    </section>
  `;

  if (user.roleId === 1) root.innerHTML = welcomeBanner + renderSuperUser(data);
  else if (user.roleId === 2) root.innerHTML = welcomeBanner + renderSecurityAdmin(data);
  else if (user.roleId === 3) root.innerHTML = welcomeBanner + renderVaultManager(data);
  else if (user.roleId === 4) root.innerHTML = welcomeBanner + renderMember(data);
  else if (user.roleId === 5) root.innerHTML = welcomeBanner + renderGuest(user, data);
  else if (user.roleId === 6) root.innerHTML = welcomeBanner + renderAuditor(data);

  bindDashboardNavButtons();
}

function renderSuperUser(data) {
  const s = data.stats;
  return `
    ${s.pendingApprovalsCount > 0 ? `
      <div class="alert alert-warn" style="margin-bottom:16px; display:flex; justify-content:space-between; align-items:center; gap:12px;">
        <span><strong>Pending Registrations:</strong> ${s.pendingApprovalsCount} verified account(s) waiting for role assignment and approval.</span>
        <button type="button" class="btn btn-primary btn-sm" data-nav="pages/users/user-list.html">Review Requests</button>
      </div>
    ` : ""}
    <div class="grid-4" style="margin-bottom:18px;">
      <div class="kpi-card"><span class="kpi-label">Total Users</span><span class="kpi-value">${s.totalUsers}</span><span class="kpi-meta">${s.lockedUsers} locked &bull; ${s.pendingApprovalsCount || 0} pending approval</span></div>
      <div class="kpi-card"><span class="kpi-label">Active Vaults</span><span class="kpi-value">${s.totalVaultsCount}</span><span class="kpi-meta">${s.totalFilesCount} active documents</span></div>
      <div class="kpi-card"><span class="kpi-label">Threat Events</span><span class="kpi-value">${s.threatEvents24h}</span><span class="kpi-meta">Auto-lock at 70 pts</span></div>
      <div class="kpi-card"><span class="kpi-label">Audit Chain Entries</span><span class="kpi-value">${s.auditEntriesCount}</span><span class="kpi-meta">SHA-256 append-only</span></div>
    </div>

    <div class="beige-panel" style="margin-bottom:18px;">
      <div class="panel-title">Quick Actions</div>
      <div class="quick-actions-row">
        <button type="button" class="btn btn-primary" data-nav="pages/users/user-list.html">Manage Users &amp; Roles</button>
        <button type="button" class="btn btn-secondary" data-nav="pages/vaults/vault-list.html">Vault Oversight</button>
        <button type="button" class="btn btn-secondary" data-nav="pages/security/threat-dashboard.html">Threat Surveillance</button>
        <button type="button" class="btn btn-secondary" data-nav="pages/audit/audit-verification.html">Verify Audit Chain</button>
        <button type="button" class="btn btn-ghost" data-nav="pages/settings/settings.html">System Configuration</button>
      </div>
    </div>

    <div class="grid-2">
      <div class="frost-panel">
        <div class="panel-header">
          <span class="panel-title">Recent Audit Activity</span>
          <a href="#" class="btn btn-ghost btn-sm" data-nav="pages/audit/audit-logs.html">View All</a>
        </div>
        ${data.recentLogs.length === 0 ? `<div class="empty-state">No audit activity recorded yet.</div>` : data.recentLogs.slice(0, 5).map(l => `
          <div class="activity-item">
            <div><strong>${esc(l.action)}</strong> ${l.isOverride ? `<span class="badge badge-warn">Override</span>` : ""}<div class="form-hint">${esc(l.resource || "")}</div></div>
            <div style="text-align:right;">${statusBadge(l.result)}<div class="form-hint">${formatUtc(l.timestamp)}</div></div>
          </div>
        `).join("")}
      </div>

      <div class="frost-panel">
        <div class="panel-header">
          <span class="panel-title">Risk &amp; Notifications</span>
          <a href="#" class="btn btn-ghost btn-sm" data-nav="pages/security/threat-dashboard.html">Threat Monitor</a>
        </div>
        ${data.threatUsers.filter(u => u.threatScore > 0).length === 0 ? `<div class="empty-state">All monitored accounts have normal threat scores (0/100).</div>` : data.threatUsers.filter(u => u.threatScore > 0).slice(0, 4).map(u => {
    const m = getThreatLevelMeta(u.threatScore);
    return `
            <div class="activity-item">
              <div><strong>${esc(u.fullName)}</strong><div class="form-hint">${esc(u.email)}</div></div>
              <div><span class="badge ${m.cls}">${u.threatScore}/100</span> ${statusBadge(u.status)}</div>
            </div>
          `;
  }).join("")}
      </div>
    </div>
  `;
}

function renderSecurityAdmin(data) {
  const s = data.stats;
  return `
    <div class="alert alert-info">
      <span><strong>Role Boundary:</strong> Security Admin monitors threats, manages non-system account lockouts, and reviews audit logs. Document vault contents are hidden.</span>
    </div>
    <div class="grid-4" style="margin-bottom:18px;">
      <div class="kpi-card"><span class="kpi-label">Monitored Accounts</span><span class="kpi-value">${s.totalUsers}</span><span class="kpi-meta">Protected SuperUser excluded from lock</span></div>
      <div class="kpi-card"><span class="kpi-label">Locked Accounts</span><span class="kpi-value">${s.lockedUsers}</span><span class="kpi-meta">Threshold: 70 pts</span></div>
      <div class="kpi-card"><span class="kpi-label">Threat Events</span><span class="kpi-value">${s.threatEvents24h}</span><span class="kpi-meta">Early warning: 12+ &bull; Suspicious: 40+</span></div>
      <div class="kpi-card"><span class="kpi-label">Audit Log Entries</span><span class="kpi-value">${s.auditEntriesCount}</span><span class="kpi-meta">Ready for verification</span></div>
    </div>

    <div class="beige-panel" style="margin-bottom:18px;">
      <div class="panel-title">Security Quick Actions</div>
      <div class="quick-actions-row">
        <button type="button" class="btn btn-primary" data-nav="pages/security/threat-dashboard.html">Open Threat Dashboard</button>
        <button type="button" class="btn btn-secondary" data-nav="pages/users/user-list.html">Manage Account Lockouts</button>
        <button type="button" class="btn btn-secondary" data-nav="pages/audit/audit-logs.html">Review Audit Records</button>
        <button type="button" class="btn btn-ghost" data-nav="pages/audit/audit-verification.html">Verify Audit Chain</button>
      </div>
    </div>

    <div class="grid-2">
      <div class="frost-panel">
        <div class="panel-header"><span class="panel-title">Recent Security Events</span></div>
        ${data.recentThreats.length === 0 ? `<div class="empty-state">No security threat events recorded yet.</div>` : data.recentThreats.map(t => `
          <div class="activity-item">
            <div><strong>${esc(t.eventType)}</strong> (+${t.points} pts)<div class="form-hint">${esc(t.description || "")}</div></div>
            <div class="form-hint">${formatUtc(t.createdAt)}</div>
          </div>
        `).join("")}
      </div>
      <div class="frost-panel">
        <div class="panel-header"><span class="panel-title">Recent Alert Notifications</span></div>
        ${data.notifications.length === 0 ? `<div class="empty-state">No security alerts recorded yet.</div>` : data.notifications.map(n => `
          <div class="activity-item">
            <div><strong>${esc(n.notificationType)}</strong><div class="form-hint">${esc(n.subject)}</div></div>
            ${statusBadge(n.status)}
          </div>
        `).join("")}
      </div>
    </div>
  `;
}

function renderVaultManager(data) {
  const s = data.stats;
  const tm = getThreatLevelMeta(data.user.threatScore);
  return `
    <div class="grid-4" style="margin-bottom:18px;">
      <div class="kpi-card"><span class="kpi-label">Managed / Accessible Vaults</span><span class="kpi-value">${s.accessibleVaultsCount}</span><span class="kpi-meta">Normal, Confidential &amp; Top Secret</span></div>
      <div class="kpi-card"><span class="kpi-label">Stored Documents</span><span class="kpi-value">${s.totalFilesCount}</span><span class="kpi-meta">SHA-256 verified across your vaults</span></div>
      <div class="kpi-card"><span class="kpi-label">Active Share Links</span><span class="kpi-value">${s.activeShareLinksCount}</span><span class="kpi-meta">Time &amp; view limited</span></div>
      <div class="kpi-card"><span class="kpi-label">My Threat Score</span><span class="kpi-value">${data.user.threatScore}/100</span><span class="kpi-meta">${esc(tm.label)} posture</span></div>
    </div>

    <div class="beige-panel" style="margin-bottom:18px;">
      <div class="panel-title">Vault Custodian Actions</div>
      <div class="quick-actions-row">
        <button type="button" class="btn btn-primary" data-nav="pages/vaults/vault-list.html">Open Vaults &amp; Create Vault</button>
        <button type="button" class="btn btn-secondary" data-nav="pages/files/file-explorer.html">File Explorer &amp; Upload</button>
        <button type="button" class="btn btn-secondary" data-nav="pages/sharing/share-links.html">Manage Share Links</button>
        <button type="button" class="btn btn-ghost" data-nav="pages/guests/guest-invitations.html">Guest Invitations</button>
      </div>
    </div>

    <div class="frost-panel">
      <div class="panel-header">
        <span class="panel-title">My Accessible Vaults</span>
        <button type="button" class="btn btn-ghost btn-sm" data-nav="pages/vaults/vault-list.html">All Vaults</button>
      </div>
      ${data.accessibleVaults.length === 0 ? `<div class="empty-state">No vaults created or assigned yet. Click "Open Vaults &amp; Create Vault" to create one.</div>` : data.accessibleVaults.map(v => `
        <div class="activity-item">
          <div>
            <strong>${esc(v.name)}</strong> ${classificationBadge(v.classification)}
            <div class="form-hint">${esc(v.description)}</div>
          </div>
          <div class="table-actions">
            <button type="button" class="btn btn-ghost btn-sm" data-nav="pages/vaults/vault-details.html?vaultId=${v.vaultId}">Details</button>
            <button type="button" class="btn btn-secondary btn-sm" data-nav="pages/files/file-explorer.html?vaultId=${v.vaultId}">Open Files</button>
          </div>
        </div>
      `).join("")}
    </div>
  `;
}

function renderMember(data) {
  const s = data.stats;
  const tm = getThreatLevelMeta(data.user.threatScore);
  return `
    <div class="grid-3" style="margin-bottom:18px;">
      <div class="kpi-card"><span class="kpi-label">Accessible Vaults</span><span class="kpi-value">${s.accessibleVaultsCount}</span><span class="kpi-meta">Scoped by VaultAccess grants</span></div>
      <div class="kpi-card"><span class="kpi-label">My Active Share Links</span><span class="kpi-value">${s.activeShareLinksCount}</span><span class="kpi-meta">Step-up OTP protected</span></div>
      <div class="kpi-card"><span class="kpi-label">My Threat Score</span><span class="kpi-value">${data.user.threatScore}/100</span><span class="kpi-meta">${esc(tm.label)} posture</span></div>
    </div>

    <div class="beige-panel" style="margin-bottom:18px;">
      <div class="panel-title">Member Actions</div>
      <div class="quick-actions-row">
        <button type="button" class="btn btn-primary" data-nav="pages/files/file-explorer.html">Browse &amp; Upload Documents</button>
        <button type="button" class="btn btn-secondary" data-nav="pages/vaults/vault-list.html">My Vaults</button>
        <button type="button" class="btn btn-ghost" data-nav="pages/sharing/share-links.html">My Share Links</button>
      </div>
    </div>

    <div class="frost-panel">
      <div class="panel-header"><span class="panel-title">Vaults You Can Access</span></div>
      ${data.accessibleVaults.length === 0 ? `<div class="empty-state">No vaults granted yet.</div>` : data.accessibleVaults.map(v => `
        <div class="activity-item">
          <div><strong>${esc(v.name)}</strong> ${classificationBadge(v.classification)}<div class="form-hint">${esc(v.description)}</div></div>
          <button type="button" class="btn btn-primary btn-sm" data-nav="pages/files/file-explorer.html?vaultId=${v.vaultId}">Open Vault</button>
        </div>
      `).join("")}
    </div>
  `;
}

function renderGuest(user, data) {
  const expiryLabel = user.expiryDate ? formatUtc(user.expiryDate) : "No fixed expiry";
  return `
    <div class="alert alert-warn">
      <div><strong>Temporary Guest Account:</strong> ${user.expiryDate ? `Access automatically expires at <strong>${expiryLabel}</strong>.` : "Temporary external access."} You can only view and download explicitly shared documents.</div>
    </div>
    <div class="grid-3" style="margin-bottom:18px;">
      <div class="kpi-card"><span class="kpi-label">Shared Vaults</span><span class="kpi-value">${data.accessibleVaults.length}</span><span class="kpi-meta">Read &amp; download only</span></div>
      <div class="kpi-card"><span class="kpi-label">Account Expiry</span><span class="kpi-value" style="font-size:15px;">${expiryLabel}</span><span class="kpi-meta">Auto-enforced by AccessGuard</span></div>
      <div class="kpi-card"><span class="kpi-label">Upload / Share Rights</span><span class="kpi-value">None</span><span class="kpi-meta">Restricted guest role</span></div>
    </div>

    <div class="frost-panel">
      <div class="panel-header"><span class="panel-title">Explicitly Shared Resources</span></div>
      ${data.accessibleVaults.length === 0 ? `<div class="empty-state">No shared files assigned to this guest account.</div>` : data.accessibleVaults.map(v => `
        <div class="activity-item">
          <div><strong>${esc(v.name)}</strong> ${classificationBadge(v.classification)}<div class="form-hint">${esc(v.description)}</div></div>
          <button type="button" class="btn btn-primary btn-sm" data-nav="pages/files/file-explorer.html?vaultId=${v.vaultId}">View Shared Files</button>
        </div>
      `).join("")}
    </div>
  `;
}

function renderAuditor(data) {
  const s = data.stats;
  const allowed = data.recentLogs.filter(l => l.result === "Allowed").length;
  const denied = data.recentLogs.filter(l => l.result === "Denied").length;
  return `
    <div class="alert alert-info">
      <span><strong>Zero Document Exposure:</strong> Compliance Auditors review sanitized <code>vw_AuditorLog</code> records and verify cryptographic hash integrity. Vault document contents are strictly blocked.</span>
    </div>
    <div class="grid-4" style="margin-bottom:18px;">
      <div class="kpi-card"><span class="kpi-label">Total Audit Entries</span><span class="kpi-value">${s.auditEntriesCount}</span><span class="kpi-meta">Append-only SQL table</span></div>
      <div class="kpi-card"><span class="kpi-label">Recent Allowed / Denied</span><span class="kpi-value">${allowed} / ${denied}</span><span class="kpi-meta">AccessGuard decisions</span></div>
      <div class="kpi-card"><span class="kpi-label">Threat Events Logged</span><span class="kpi-value">${s.threatEvents24h}</span><span class="kpi-meta">Read-only surveillance</span></div>
      <div class="kpi-card"><span class="kpi-label">Locked Accounts</span><span class="kpi-value">${s.lockedUsers}</span><span class="kpi-meta">Compliance visibility</span></div>
    </div>

    <div class="beige-panel" style="margin-bottom:18px;">
      <div class="panel-title">Compliance Actions</div>
      <div class="quick-actions-row">
        <button type="button" class="btn btn-primary" data-nav="pages/audit/audit-verification.html">Verify Hash Chain Integrity</button>
        <button type="button" class="btn btn-secondary" data-nav="pages/audit/audit-logs.html">Inspect Full Audit Trail</button>
        <button type="button" class="btn btn-ghost" data-nav="pages/security/threat-dashboard.html">View Threat Overview (Read-Only)</button>
      </div>
    </div>

    <div class="frost-panel">
      <div class="panel-header"><span class="panel-title">Latest Sanitized Audit Entries</span></div>
      ${data.recentLogs.length === 0 ? `<div class="empty-state">No audit records recorded yet.</div>` : data.recentLogs.slice(0, 6).map(l => `
        <div class="activity-item">
          <div><strong>#${l.logId} ${esc(l.action)}</strong> ${l.isOverride ? `<span class="badge badge-warn">Override</span>` : ""}<div class="form-hint">${esc(l.resource || "")} &bull; ${esc(l.ipOrDevice || "")}</div></div>
          <div style="text-align:right;">${statusBadge(l.result)}<div class="form-hint">${formatUtc(l.timestamp)}</div></div>
        </div>
      `).join("")}
    </div>
  `;
}

function bindDashboardNavButtons() {
  document.querySelectorAll("[data-nav]").forEach(el => {
    el.addEventListener("click", e => {
      e.preventDefault();
      navigateTo(el.getAttribute("data-nav"));
    });
  });
}
