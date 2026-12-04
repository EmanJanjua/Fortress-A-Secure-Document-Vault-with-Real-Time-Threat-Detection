import { getAllowedMenusForRole } from "./auth.js";
import { api } from "./api.js";
import { navigateTo, goBack, resolveUrl } from "./router.js";
import { ICONS, esc, statusBadge, formatUtc, showToast, getThreatLevelMeta } from "./ui.js";

export function renderDesktopChrome({ user, title, subtitle = "", backFallback = null, activeMenuKey = "" }) {
  const shell = document.getElementById("app-shell");
  if (!shell) return;

  const menus = getAllowedMenusForRole(user.roleId);
  const initials = (user.fullName || "U")
    .split(" ")
    .filter(Boolean)
    .slice(0, 2)
    .map(w => w[0].toUpperCase())
    .join("");
  const threatMeta = getThreatLevelMeta(user.threatScore);

  const sidebarHtml = `
    <aside class="sidebar" aria-label="Primary Navigation">
      <div class="sidebar-brand">
        <div class="sidebar-brand-icon">${ICONS.shield}</div>
        <div>
          <div class="sidebar-brand-title">Fortress Vault</div>
          <div class="sidebar-brand-sub">${esc(user.roleName)}</div>
        </div>
      </div>
      <nav class="sidebar-nav">
        <div class="sidebar-section-label">Workspace</div>
        ${menus.map(m => `
          <a href="${esc(resolveUrl(m.path))}" class="nav-item ${m.key === activeMenuKey ? "active" : ""}">
            ${ICONS[m.icon] || ICONS.file}
            <span>${esc(m.label)}</span>
          </a>
        `).join("")}
      </nav>
      <div class="sidebar-footer">
        <div class="demo-chip">Prototype Demo Mode</div>
        <div style="margin-top:8px; display:flex; flex-direction:column; gap:5px;">
          <label for="demo-role-switch" class="form-hint" style="font-weight:600;">Switch Demo Role:</label>
          <select id="demo-role-switch" class="form-select" style="padding:5px 8px; font-size:12px;">
            <option value="1" ${user.roleId === 1 ? "selected" : ""}>1. Super User</option>
            <option value="2" ${user.roleId === 2 ? "selected" : ""}>2. Security Admin</option>
            <option value="3" ${user.roleId === 3 ? "selected" : ""}>3. Vault Manager</option>
            <option value="4" ${user.roleId === 4 ? "selected" : ""}>4. Member</option>
            <option value="5" ${user.roleId === 5 ? "selected" : ""}>5. Guest</option>
            <option value="6" ${user.roleId === 6 ? "selected" : ""}>6. Auditor</option>
          </select>
        </div>
      </div>
    </aside>
  `;

  const workspaceHtml = `
    <div class="workspace">
      <header class="topbar">
        <div class="topbar-left">
          <button type="button" class="btn-back-circle" id="global-back-btn" title="Back" aria-label="Go back">
            ${ICONS.back}
          </button>
          <div>
            <div class="topbar-title">${esc(title)}</div>
            ${subtitle ? `<div class="topbar-subtitle">${esc(subtitle)}</div>` : ""}
          </div>
        </div>
        <div class="topbar-right">
          <span class="badge ${threatMeta.cls}" title="Threat Score (${user.threatScore}/100)">
            Risk: ${user.threatScore}/100 (${esc(threatMeta.label.split(" ")[0])})
          </span>
          <button type="button" class="btn-icon" id="bell-drawer-btn" aria-label="Notifications">
            ${ICONS.bell}
            <span class="badge-count hidden" id="bell-count-badge">0</span>
          </button>
          <div class="user-pill">
            <div class="user-avatar">${esc(initials)}</div>
            <div style="line-height:1.2;">
              <div style="font-size:12.5px; font-weight:700;">${esc(user.fullName)}</div>
              <div style="font-size:11px; color:var(--text-secondary);">${esc(user.roleName)}</div>
            </div>
          </div>
          <button type="button" class="btn btn-ghost btn-sm" id="global-logout-btn" title="Logout">
            ${ICONS.logout}
            <span>Logout</span>
          </button>
        </div>
      </header>
      <main class="main-content" id="page-content"></main>
    </div>
  `;

  const pageNodes = Array.from(shell.childNodes);
  shell.className = "desktop-shell";
  shell.innerHTML = sidebarHtml + workspaceHtml;
  const contentEl = document.getElementById("page-content");
  pageNodes.forEach(node => contentEl.appendChild(node));

  document.getElementById("global-back-btn")?.addEventListener("click", () => {
    goBack(backFallback);
  });

  document.getElementById("global-logout-btn")?.addEventListener("click", async () => {
    await api.logout();
    navigateTo("pages/auth/login.html");
  });

  document.getElementById("demo-role-switch")?.addEventListener("change", async e => {
    const newRoleId = Number(e.target.value);
    try {
      await api.demoQuickSwitchRole(newRoleId);
      const homes = {
        1: "pages/dashboards/superuser-dashboard.html",
        2: "pages/dashboards/security-admin-dashboard.html",
        3: "pages/dashboards/vault-manager-dashboard.html",
        4: "pages/dashboards/member-dashboard.html",
        5: "pages/dashboards/guest-dashboard.html",
        6: "pages/dashboards/auditor-dashboard.html"
      };
      navigateTo(homes[newRoleId]);
    } catch (err) {
      showToast(err.message, "danger");
    }
  });

  loadNotificationBadgeAndDrawer();
}

async function loadNotificationBadgeAndDrawer() {
  try {
    const list = await api.getNotifications();
    const badge = document.getElementById("bell-count-badge");
    if (badge && list.length > 0) {
      badge.textContent = String(Math.min(99, list.length));
      badge.classList.remove("hidden");
    }

    document.getElementById("bell-drawer-btn")?.addEventListener("click", () => {
      openNotificationsDrawer(list.slice(0, 6));
    });
  } catch {
    // ignore in chrome
  }
}

function openNotificationsDrawer(items) {
  document.getElementById("fortress-notif-drawer")?.remove();
  const drawer = document.createElement("div");
  drawer.id = "fortress-notif-drawer";
  drawer.className = "drawer-backdrop";
  drawer.innerHTML = `
    <div class="drawer-panel">
      <div class="modal-header">
        <h3 class="modal-title">Notifications</h3>
        <button type="button" class="btn-icon" id="drawer-close-btn">${ICONS.close}</button>
      </div>
      <div class="modal-body" style="flex:1; display:flex; flex-direction:column; gap:10px;">
        ${items.length === 0 ? `<div class="empty-state">No recent notifications.</div>` : items.map(n => `
          <div class="frost-panel" style="padding:11px 13px;">
            <div style="display:flex; justify-content:space-between; align-items:center; gap:8px; margin-bottom:4px;">
              <span class="badge badge-info">${esc(n.notificationType)}</span>
              ${statusBadge(n.status)}
            </div>
            <div style="font-size:13px; font-weight:600;">${esc(n.subject)}</div>
            <div class="form-hint" style="margin-top:4px;">To: ${esc(n.email)} &bull; ${formatUtc(n.createdAt)}</div>
          </div>
        `).join("")}
      </div>
      <div class="modal-footer">
        <button type="button" class="btn btn-primary" id="drawer-view-all">View All Notifications</button>
      </div>
    </div>
  `;
  document.body.appendChild(drawer);
  document.getElementById("drawer-close-btn")?.addEventListener("click", () => drawer.remove());
  drawer.addEventListener("click", e => { if (e.target === drawer) drawer.remove(); });
  document.getElementById("drawer-view-all")?.addEventListener("click", () => {
    drawer.remove();
    navigateTo("pages/settings/notifications.html");
  });
}
