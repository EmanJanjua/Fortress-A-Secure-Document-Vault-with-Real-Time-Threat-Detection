import { navigateTo, getRoleDashboardPath } from "./router.js";

const SESSION_TOKEN_KEY = "fortress_proto_token";
const SESSION_USER_ID_KEY = "fortress_proto_user_id";
const SESSION_USER_OBJ_KEY = "fortress_proto_user_obj";
const PENDING_AUTH_KEY = "fortress_proto_pending_auth";

const ROLE_NAMES = {
  1: "Super User",
  2: "Security Admin",
  3: "Vault Manager",
  4: "Member",
  5: "Guest",
  6: "Auditor"
};

export function getSessionToken() {
  return sessionStorage.getItem(SESSION_TOKEN_KEY);
}

export function setActiveSession(sessionToken, userId, userObj = null) {
  sessionStorage.setItem(SESSION_TOKEN_KEY, sessionToken);
  sessionStorage.setItem(SESSION_USER_ID_KEY, String(userId));
  if (userObj) {
    sessionStorage.setItem(SESSION_USER_OBJ_KEY, JSON.stringify({
      ...userObj,
      roleName: userObj.roleName || ROLE_NAMES[userObj.roleId] || "Member"
    }));
  } else {
    sessionStorage.removeItem(SESSION_USER_OBJ_KEY);
  }
}

export function clearSession() {
  sessionStorage.removeItem(SESSION_TOKEN_KEY);
  sessionStorage.removeItem(SESSION_USER_ID_KEY);
  sessionStorage.removeItem(SESSION_USER_OBJ_KEY);
}

export function setPendingAuth(payload) {
  sessionStorage.setItem(PENDING_AUTH_KEY, JSON.stringify(payload));
}

export function getPendingAuth() {
  const raw = sessionStorage.getItem(PENDING_AUTH_KEY);
  if (!raw) return null;
  try { return JSON.parse(raw); } catch { return null; }
}

export function clearPendingAuth() {
  sessionStorage.removeItem(PENDING_AUTH_KEY);
}

export function getCurrentUser() {
  const token = getSessionToken();
  const userId = Number(sessionStorage.getItem(SESSION_USER_ID_KEY));
  if (!token || !userId) return null;

  const storedUserRaw = sessionStorage.getItem(SESSION_USER_OBJ_KEY);
  if (storedUserRaw) {
    try {
      const liveUser = JSON.parse(storedUserRaw);
      if (!liveUser || liveUser.status === "Locked" || liveUser.status === "Disabled" || liveUser.status === "Frozen") {
        return null;
      }
      return {
        ...liveUser,
        roleName: liveUser.roleName || ROLE_NAMES[liveUser.roleId] || "Member",
        permissions: liveUser.permissions || []
      };
    } catch { return null; }
  }

  return null;
}

export function hasPermission(user, permCode) {
  if (!user) return false;
  if (user.isSystemAccount) return true;
  return (user.permissions || []).includes(permCode);
}

export function requireAuth(allowedRoleIds = null) {
  const user = getCurrentUser();
  if (!user) {
    clearSession();
    navigateTo("pages/auth/login.html");
    return null;
  }
  if (Array.isArray(allowedRoleIds) && allowedRoleIds.length > 0 && !allowedRoleIds.includes(user.roleId)) {
    navigateTo(getRoleDashboardPath(user.roleId));
    return null;
  }
  return user;
}

export function getAllowedMenusForRole(roleId) {
  switch (Number(roleId)) {
    case 1: // SuperUser — System governance, users/roles, vaults, threats, audit, config
      return [
        { key: "dashboard", label: "Dashboard", path: "pages/dashboards/superuser-dashboard.html", icon: "home" },
        { key: "users", label: "Users & Roles", path: "pages/users/user-list.html", icon: "users" },
        { key: "roles", label: "Role Matrix", path: "pages/users/role-permissions.html", icon: "key" },
        { key: "vaults", label: "Vaults & Access", path: "pages/vaults/vault-list.html", icon: "vault" },
        { key: "files", label: "Documents", path: "pages/files/file-explorer.html", icon: "file" },
        { key: "threats", label: "Threat Dashboard", path: "pages/security/threat-dashboard.html", icon: "shield" },
        { key: "audit", label: "Audit Trail", path: "pages/audit/audit-logs.html", icon: "list" },
        { key: "verify", label: "Verify Hash Chain", path: "pages/audit/audit-verification.html", icon: "check" },
        { key: "settings", label: "Settings", path: "pages/settings/settings.html", icon: "settings" }
      ];
    case 2: // SecurityAdmin — Threat monitoring, suspicious users/lockouts, alerts, audit review
      return [
        { key: "dashboard", label: "Dashboard", path: "pages/dashboards/security-admin-dashboard.html", icon: "home" },
        { key: "threats", label: "Threat Dashboard", path: "pages/security/threat-dashboard.html", icon: "shield" },
        { key: "users", label: "Account Lockouts", path: "pages/users/user-list.html", icon: "users" },
        { key: "audit", label: "Audit Records", path: "pages/audit/audit-logs.html", icon: "list" },
        { key: "verify", label: "Verify Hash Chain", path: "pages/audit/audit-verification.html", icon: "check" },
        { key: "notifications", label: "Security Alerts", path: "pages/settings/notifications.html", icon: "bell" }
      ];
    case 3: // VaultManager — Create vaults, classifications, access grants, documents & sharing
      return [
        { key: "dashboard", label: "Dashboard", path: "pages/dashboards/vault-manager-dashboard.html", icon: "home" },
        { key: "vaults", label: "Vaults & Access", path: "pages/vaults/vault-list.html", icon: "vault" },
        { key: "files", label: "Documents", path: "pages/files/file-explorer.html", icon: "file" },
        { key: "sharing", label: "Share Links", path: "pages/sharing/share-links.html", icon: "share" },
        { key: "guests", label: "Guest Access", path: "pages/guests/guest-invitations.html", icon: "mail" }
      ];
    case 4: // Member — Use assigned vaults & documents (upload, download, share)
      return [
        { key: "dashboard", label: "Dashboard", path: "pages/dashboards/member-dashboard.html", icon: "home" },
        { key: "vaults", label: "My Vaults", path: "pages/vaults/vault-list.html", icon: "vault" },
        { key: "files", label: "Documents", path: "pages/files/file-explorer.html", icon: "file" },
        { key: "sharing", label: "Share Links", path: "pages/sharing/share-links.html", icon: "share" }
      ];
    case 5: // Guest — Limited & temporary view/download access only
      return [
        { key: "dashboard", label: "Dashboard", path: "pages/dashboards/guest-dashboard.html", icon: "home" },
        { key: "files", label: "Shared Documents", path: "pages/files/file-explorer.html", icon: "file" }
      ];
    case 6: // Auditor — Activity records, audit log & hash-chain verification + read-only threats
      return [
        { key: "dashboard", label: "Dashboard", path: "pages/dashboards/auditor-dashboard.html", icon: "home" },
        { key: "audit", label: "Audit Records", path: "pages/audit/audit-logs.html", icon: "list" },
        { key: "verify", label: "Verify Hash Chain", path: "pages/audit/audit-verification.html", icon: "check" },
        { key: "threats", label: "Threat Overview", path: "pages/security/threat-dashboard.html", icon: "shield" }
      ];
    default:
      return [];
  }
}
