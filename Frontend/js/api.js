// Fortress Frontend API Service Layer (Backend-Contract Aligned)
// Prototype Mode: Executes against localStorage mock store (mock-data.js).
// Production Mode: Replace handlers with Fetch calls to ASP.NET Core Web API (/api/*).

import {
  getDb,
  saveDb,
  resetDemoDb,
  deterministicHex,
  computeCanonicalAuditHash
} from "./mock-data.js";
import {
  getCurrentUser,
  setActiveSession,
  clearSession,
  hasPermission,
  getAllowedMenusForRole
} from "./auth.js";

function apiError(status, errorCode, message, details = {}) {
  const err = new Error(message);
  err.status = status;
  err.errorCode = errorCode;
  err.details = details;
  return err;
}

function appendAudit(db, userId, action, resource, result = "Allowed", ipOrDevice = "DesktopBrowser", isOverride = false) {
  const prev = db.auditLog[db.auditLog.length - 1];
  const prevHash = prev ? prev.entryHash : "0".repeat(64);
  const logId = prev ? prev.logId + 1 : 1;
  const entry = {
    logId,
    timestamp: new Date().toISOString(),
    userId,
    action,
    resource,
    result,
    ipOrDevice,
    isOverride,
    prevHash
  };
  entry.entryHash = computeCanonicalAuditHash(entry, prevHash);
  db.auditLog.push(entry);
  return entry;
}

function appendNotification(db, userId, email, notificationType, subject, status = "Sent") {
  const nextId = db.emailNotifications.reduce((m, n) => Math.max(m, n.notificationId), 0) + 1;
  const now = new Date().toISOString();
  db.emailNotifications.unshift({
    notificationId: nextId,
    userId,
    email,
    notificationType,
    subject,
    status,
    createdAt: now,
    sentAt: status === "Sent" ? now : null,
    errorMessage: null
  });
}

function recordThreat(db, userId, eventType, description) {
  const rule = db.threatRules.find(r => r.eventType === eventType && r.isEnabled);
  const points = rule ? rule.points : 10;
  const nextId = db.threatEvents.reduce((m, e) => Math.max(m, e.eventId), 0) + 1;
  db.threatEvents.unshift({
    eventId: nextId,
    userId,
    eventType,
    points,
    description,
    createdAt: new Date().toISOString()
  });

  const user = db.users.find(u => u.userId === userId);
  if (!user) return;

  user.threatScore = Math.min(100, Math.max(0, (user.threatScore || 0) + points));
  appendAudit(db, userId, "THREAT_EVENT_RECORDED", `${eventType} (+${points} pts) -> Total: ${user.threatScore}`, "Allowed", "ThreatEngine");

  const critSetting = db.systemSettings.find(s => s.settingKey === "THREAT_CRITICAL_LIMIT");
  const critLimit = Number(critSetting?.settingValue || 70);

  if (user.threatScore >= critLimit && !user.isSystemAccount && user.status !== "Locked") {
    user.status = "Locked";
    db.userSessions.forEach(s => { if (s.userId === userId) s.isRevoked = true; });
    appendAudit(db, userId, "ACCOUNT_AUTO_LOCKED", `ThreatScore ${user.threatScore} crossed ${critLimit}`, "Allowed", "ThreatEngine");
    const admin = db.users.find(u => u.isSystemAccount);
    if (admin) {
      appendNotification(db, admin.userId, admin.email, "SECURITY_ALERT", `[CRITICAL SECURITY ALERT] Account Locked: ${user.email}`);
    }
  }
}

function getDemoOtpCode(purpose) {
  switch (purpose) {
    case "REGISTER": return "246810";
    case "RESET": return "135790";
    case "SENSITIVE_ACTION": return "482910";
    default: return "739201";
  }
}

function requireSessionUser(db) {
  const cur = getCurrentUser();
  if (!cur) throw apiError(401, "UNAUTHORIZED", "Authentication required.");
  const dbUser = db.users.find(u => u.userId === cur.userId);
  if (!dbUser) throw apiError(401, "UNAUTHORIZED", "Session user not found.");
  if (dbUser.status === "Locked") throw apiError(423, "ACCOUNT_LOCKED", `Account is locked (ThreatScore: ${dbUser.threatScore}/100).`, { threatScore: dbUser.threatScore });
  return { ...cur, ...dbUser };
}

function checkVaultAccess(db, user, vaultId, action, stepUpOtp = null) {
  const vault = db.vaults.find(v => v.vaultId === Number(vaultId));
  if (!vault || !vault.isActive) {
    appendAudit(db, user.userId, `FILE_${action}`, `VaultId:${vaultId}`, "Denied", "AccessGuard");
    throw apiError(404, "VAULT_NOT_FOUND", "Vault not found or inactive.");
  }

  if (user.roleId === 6) {
    appendAudit(db, user.userId, `FILE_${action}`, `VaultId:${vaultId}`, "Denied", "Auditor cannot inspect vault contents");
    throw apiError(403, "ACCESS_DENIED", "Auditor role is strictly blocked from accessing vault documents.", { requiredPermission: `FILE_${action}` });
  }

  if (vault.ownerId !== user.userId && !user.isSystemAccount) {
    const grant = db.vaultAccess.find(a => a.vaultId === vault.vaultId && a.userId === user.userId);
    const allowed = grant && (
      (action === "VIEW" && grant.canView) ||
      (action === "DOWNLOAD" && grant.canDownload) ||
      (action === "UPLOAD" && grant.canUpload) ||
      (action === "SHARE" && grant.canShare)
    );
    if (!allowed) {
      recordThreat(db, user.userId, "ACCESS_DENIED", `Insufficient VaultAccess (${action}) for Vault ${vault.vaultId}`);
      appendAudit(db, user.userId, `FILE_${action}`, `VaultId:${vault.vaultId}`, "Denied", "AccessGuard");
      saveDb(db);
      throw apiError(403, "ACCESS_DENIED", `You do not have ${action} permission on this vault.`, { requiredPermission: `FILE_${action}` });
    }
  }

  if (vault.classification === "TopSecret" && !user.isSystemAccount) {
    if (!stepUpOtp || !/^\d{6}$/.test(String(stepUpOtp).trim())) {
      appendAudit(db, user.userId, `FILE_${action}`, `VaultId:${vault.vaultId}`, "Denied", "TopSecret requires Step-Up OTP");
      saveDb(db);
      throw apiError(403, "ACCESS_DENIED", "Top Secret vault access requires fresh Step-Up OTP verification.", {
        requiredPermission: `FILE_${action}`,
        resource: `VaultId:${vault.vaultId}`,
        requiresStepUpOtp: true
      });
    }
  }
  return vault;
}

export const api = {
  // ---- PROTOTYPE HELPERS ----
  async resetDemoData() {
    resetDemoDb();
    return { reset: true };
  },

  async demoQuickSwitchRole(roleId) {
    const db = getDb();
    const target = db.users.find(u => u.roleId === Number(roleId) && u.status === "Active");
    if (!target) throw apiError(404, "NOT_FOUND", "No active demo account for that role.");
    const token = deterministicHex(`demo_session_${target.userId}_${Date.now()}`);
    const sid = `demo-${target.userId}-${Date.now().toString(16)}`;
    db.userSessions.unshift({
      sessionId: sid,
      userId: target.userId,
      deviceName: "DemoSwitch-Browser",
      createdAt: new Date().toISOString(),
      expiresAt: new Date(Date.now() + 12 * 3600 * 1000).toISOString(),
      lastActivityAt: new Date().toISOString(),
      isRevoked: false
    });
    appendAudit(db, target.userId, "LOGIN_SUCCESS", `${target.email} (Demo Role Switch)`, "Allowed", "PrototypeSwitcher");
    saveDb(db);
    setActiveSession(token, target.userId);
    return { sessionToken: token, user: getCurrentUser() };
  },

  // ---- AUTH & OTP & PASSWORD RESET ----
  async login(email, password, deviceName = "DesktopBrowser") {
    const db = getDb();
    const norm = String(email || "").trim().toUpperCase();
    const user = db.users.find(u => u.email.toUpperCase() === norm);

    if (!user) {
      db.loginAttempts.unshift({ attemptId: db.loginAttempts.length + 1, userId: null, email, success: false, timestamp: new Date().toISOString(), deviceName, ipAddress: "127.0.0.1" });
      appendAudit(db, null, "LOGIN_FAILED", email, "Denied", deviceName);
      saveDb(db);
      throw apiError(401, "INVALID_CREDENTIALS", "Invalid email or password.");
    }

    if (user.status === "Locked") {
      db.loginAttempts.unshift({ attemptId: db.loginAttempts.length + 1, userId: user.userId, email, success: false, timestamp: new Date().toISOString(), deviceName, ipAddress: "127.0.0.1" });
      appendAudit(db, user.userId, "LOGIN_BLOCKED_LOCKED", email, "Denied", deviceName);
      saveDb(db);
      throw apiError(423, "ACCOUNT_LOCKED", `Account is locked due to high threat score (${user.threatScore}/100). Contact Administrator.`, { threatScore: user.threatScore });
    }

    if (user.status === "PendingVerification") {
      throw apiError(403, "PENDING_VERIFICATION", "Account pending email verification. Please verify your registration OTP first.", { userId: user.userId });
    }

    if (user.roleId === 5 && user.expiryDate && new Date(user.expiryDate) <= new Date()) {
      user.status = "Expired";
      saveDb(db);
      throw apiError(403, "GUEST_EXPIRED", "Temporary guest account has expired.");
    }

    if (password !== user.demoPassword) {
      db.loginAttempts.unshift({ attemptId: db.loginAttempts.length + 1, userId: user.userId, email, success: false, timestamp: new Date().toISOString(), deviceName, ipAddress: "127.0.0.1" });
      recordThreat(db, user.userId, "WRONG_PASSWORD", `Failed login attempt on ${deviceName}`);
      appendAudit(db, user.userId, "LOGIN_FAILED_PASSWORD", email, "Denied", deviceName);
      saveDb(db);
      if (user.status === "Locked") {
        throw apiError(423, "ACCOUNT_LOCKED", `Account automatically locked at ThreatScore ${user.threatScore}/100.`, { threatScore: user.threatScore });
      }
      throw apiError(401, "INVALID_CREDENTIALS", "Invalid email or password.");
    }

    const demoOtp = getDemoOtpCode("LOGIN");
    appendNotification(db, user.userId, user.email, "OTP_LOGIN", `Fortress Login OTP: ${demoOtp}`);
    saveDb(db);
    return { requiresOtp: true, userId: user.userId, email: user.email, purpose: "LOGIN", expiresInSeconds: 300, demoOtp };
  },

  async verifyLoginOtp(userId, otpCode, deviceName = "DesktopBrowser") {
    const db = getDb();
    const user = db.users.find(u => u.userId === Number(userId));
    if (!user) throw apiError(404, "NOT_FOUND", "User not found.");

    if (!/^\d{6}$/.test(String(otpCode || "").trim())) {
      recordThreat(db, user.userId, "WRONG_OTP", "Malformed/invalid login OTP entered");
      appendAudit(db, user.userId, "LOGIN_FAILED_OTP", user.email, "Denied", deviceName);
      saveDb(db);
      throw apiError(401, "OTP_INVALID", "Incorrect OTP code. 2 attempt(s) remaining.", { attemptsRemaining: 2 });
    }

    user.lastLoginAt = new Date().toISOString();
    const sessionToken = deterministicHex(`sess_${user.userId}_${Date.now()}`);
    db.userSessions.unshift({
      sessionId: `sess-${user.userId}-${Date.now().toString(16)}`,
      userId: user.userId,
      deviceName,
      createdAt: new Date().toISOString(),
      expiresAt: new Date(Date.now() + 12 * 3600 * 1000).toISOString(),
      lastActivityAt: new Date().toISOString(),
      isRevoked: false
    });
    db.loginAttempts.unshift({ attemptId: db.loginAttempts.length + 1, userId: user.userId, email: user.email, success: true, timestamp: new Date().toISOString(), deviceName, ipAddress: "127.0.0.1" });
    appendAudit(db, user.userId, "LOGIN_SUCCESS", user.email, "Allowed", deviceName);
    saveDb(db);

    setActiveSession(sessionToken, user.userId);
    return { sessionToken, expiresAt: new Date(Date.now() + 12 * 3600 * 1000).toISOString(), user: getCurrentUser() };
  },

  async register(fullName, email, password) {
    const db = getDb();
    if (!fullName || !email || !password || password.length < 8) {
      throw apiError(400, "VALIDATION_ERROR", "Full name, valid email, and password (min 8 chars) are required.");
    }
    const norm = email.trim().toUpperCase();
    if (db.users.some(u => u.email.toUpperCase() === norm)) {
      throw apiError(409, "DUPLICATE_EMAIL", "An account with this email address is already registered.");
    }

    const newId = db.users.reduce((m, u) => Math.max(m, u.userId), 0) + 1;
    const newUser = {
      userId: newId,
      fullName: fullName.trim(),
      email: email.trim(),
      demoPassword: password,
      roleId: 4, // Member
      status: "PendingVerification",
      expiryDate: null,
      threatScore: 0,
      isSystemAccount: false,
      createdAt: new Date().toISOString(),
      lastLoginAt: null
    };
    db.users.push(newUser);
    const demoOtp = getDemoOtpCode("REGISTER");
    appendNotification(db, newId, newUser.email, "OTP_REGISTER", `Fortress Registration OTP: ${demoOtp}`);
    appendAudit(db, newId, "USER_REGISTER", newUser.email, "Allowed", "DesktopBrowser");
    saveDb(db);
    return { userId: newId, email: newUser.email, status: "PendingVerification", demoOtp, message: "Registration OTP sent." };
  },

  async verifyRegisterOtp(userId, otpCode) {
    const db = getDb();
    const user = db.users.find(u => u.userId === Number(userId));
    if (!user) throw apiError(404, "NOT_FOUND", "User account not found.");
    if (!/^\d{6}$/.test(String(otpCode || "").trim())) {
      throw apiError(401, "OTP_INVALID", "Incorrect OTP code.", { attemptsRemaining: 2 });
    }
    user.status = "Active";
    appendAudit(db, user.userId, "ACCOUNT_ACTIVATED", user.email, "Allowed", "DesktopBrowser");
    saveDb(db);
    return { activated: true, status: "Active" };
  },

  async requestPasswordReset(email) {
    const db = getDb();
    const user = db.users.find(u => u.email.toUpperCase() === String(email || "").trim().toUpperCase());
    const demoOtp = getDemoOtpCode("RESET");
    if (user && user.status !== "Locked") {
      appendNotification(db, user.userId, user.email, "OTP_RESET", `Fortress Password Reset OTP: ${demoOtp}`);
      appendAudit(db, user.userId, "PASSWORD_RESET_REQUESTED", user.email, "Allowed", "DesktopBrowser");
      saveDb(db);
    }
    return { message: "If an eligible account exists, a reset OTP has been sent.", demoOtp };
  },

  async confirmPasswordReset(email, otpCode, newPassword) {
    const db = getDb();
    if (!newPassword || newPassword.length < 8) {
      throw apiError(400, "VALIDATION_ERROR", "New password must be at least 8 characters long.");
    }
    if (!/^\d{6}$/.test(String(otpCode || "").trim())) {
      throw apiError(401, "OTP_INVALID", "Invalid 6-digit reset OTP.");
    }
    const user = db.users.find(u => u.email.toUpperCase() === String(email || "").trim().toUpperCase());
    if (!user) throw apiError(404, "NOT_FOUND", "User not found.");
    user.demoPassword = newPassword;
    db.userSessions.forEach(s => { if (s.userId === user.userId) s.isRevoked = true; });
    appendAudit(db, user.userId, "PASSWORD_RESET_COMPLETED", user.email, "Allowed", "DesktopBrowser");
    saveDb(db);
    return { reset: true };
  },

  async sendOtp(purpose = "SENSITIVE_ACTION", userId = null) {
    const db = getDb();
    const uid = userId || getCurrentUser()?.userId;
    const user = db.users.find(u => u.userId === Number(uid));
    const demoOtp = getDemoOtpCode(purpose);
    if (user) {
      appendNotification(db, user.userId, user.email, `OTP_${purpose}`, `Fortress ${purpose} OTP: ${demoOtp}`);
      saveDb(db);
    }
    return { sent: true, purpose, expiresInSeconds: 300, demoOtp };
  },

  async logout() {
    const db = getDb();
    const cur = getCurrentUser();
    if (cur) {
      db.userSessions.forEach(s => { if (s.userId === cur.userId && !s.isRevoked) s.isRevoked = true; });
      appendAudit(db, cur.userId, "LOGOUT", cur.email, "Allowed", "DesktopBrowser");
      saveDb(db);
    }
    clearSession();
    return { loggedOut: true };
  },

  // ---- DASHBOARD & ANALYTICS ----
  async getDashboard() {
    const db = getDb();
    const user = requireSessionUser(db);
    const accessibleVaults = await this.getVaults();
    const activeLinks = db.shareLinks.filter(l => !l.isRevoked && new Date(l.expiresAt) > new Date() && l.viewsUsed < l.maxViews);
    const recentLogs = db.auditLog.slice().reverse().slice(0, 8);
    const threatUsers = db.users.filter(u => !u.isSystemAccount);

    return {
      user,
      allowedMenus: getAllowedMenusForRole(user.roleId),
      stats: {
        totalUsers: db.users.length,
        lockedUsers: db.users.filter(u => u.status === "Locked").length,
        accessibleVaultsCount: accessibleVaults.length,
        totalVaultsCount: db.vaults.filter(v => v.isActive).length,
        totalFilesCount: db.files.filter(f => f.status === "Active").length,
        activeShareLinksCount: activeLinks.length,
        threatEvents24h: db.threatEvents.length,
        auditEntriesCount: db.auditLog.length,
        pendingNotificationsCount: db.emailNotifications.filter(n => n.status === "Pending").length
      },
      accessibleVaults,
      threatUsers,
      recentLogs,
      recentThreats: db.threatEvents.slice(0, 6),
      notifications: db.emailNotifications.filter(n => hasPermission(user, "THREAT_VIEW") || n.userId === user.userId).slice(0, 5)
    };
  },

  // ---- USERS & ROLES ----
  async getUsers() {
    const db = getDb();
    const actor = requireSessionUser(db);
    if (!hasPermission(actor, "USER_MANAGE") && !hasPermission(actor, "THREAT_VIEW") && !hasPermission(actor, "VAULT_CREATE")) {
      throw apiError(403, "ACCESS_DENIED", "Permission required to list users.");
    }
    return db.users.map(u => {
      const role = db.roles.find(r => r.roleId === u.roleId);
      return { ...u, roleName: role?.roleName || "Member" };
    });
  },

  async getUserById(userId) {
    const db = getDb();
    const actor = requireSessionUser(db);
    if (actor.userId !== Number(userId) && !hasPermission(actor, "USER_MANAGE") && !hasPermission(actor, "THREAT_VIEW")) {
      throw apiError(403, "ACCESS_DENIED", "Cannot view another user's security profile.");
    }
    const u = db.users.find(x => x.userId === Number(userId));
    if (!u) throw apiError(404, "NOT_FOUND", "User not found.");
    const role = db.roles.find(r => r.roleId === u.roleId);
    return {
      ...u,
      roleName: role?.roleName || "Member",
      permissions: db.rolePermissions[u.roleId] || [],
      threatEvents: db.threatEvents.filter(e => e.userId === u.userId),
      loginAttempts: db.loginAttempts.filter(l => l.userId === u.userId),
      sessions: db.userSessions.filter(s => s.userId === u.userId)
    };
  },

  async createUser({ fullName, email, password, roleId, expiryDate = null }) {
    const db = getDb();
    const actor = requireSessionUser(db);
    if (!hasPermission(actor, "USER_MANAGE")) throw apiError(403, "ACCESS_DENIED", "Only Super User can provision users directly.");
    if (!fullName || !email || !password || password.length < 8) {
      throw apiError(400, "VALIDATION_ERROR", "Full name, email, and password (>= 8 chars) are required.");
    }
    if (db.users.some(u => u.email.toUpperCase() === email.trim().toUpperCase())) {
      throw apiError(409, "DUPLICATE_EMAIL", "Email already exists.");
    }
    const newId = db.users.reduce((m, u) => Math.max(m, u.userId), 0) + 1;
    const created = {
      userId: newId,
      fullName: fullName.trim(),
      email: email.trim(),
      demoPassword: password,
      roleId: Number(roleId),
      status: "Active",
      expiryDate: Number(roleId) === 5 ? (expiryDate || new Date(Date.now() + 48 * 3600 * 1000).toISOString()) : null,
      threatScore: 0,
      isSystemAccount: false,
      createdAt: new Date().toISOString(),
      lastLoginAt: null
    };
    db.users.push(created);
    appendAudit(db, actor.userId, "USER_CREATE", `${created.email} (RoleId:${created.roleId})`, "Allowed", "AdminConsole", true);
    saveDb(db);
    return created;
  },

  async updateUser(userId, { fullName, roleId, status, expiryDate, stepUpOtp = null }) {
    const db = getDb();
    const actor = requireSessionUser(db);
    if (!hasPermission(actor, "USER_MANAGE")) throw apiError(403, "ACCESS_DENIED", "USER_MANAGE permission required.");
    const target = db.users.find(u => u.userId === Number(userId));
    if (!target) throw apiError(404, "NOT_FOUND", "User not found.");
    if (target.isSystemAccount && (Number(roleId) !== target.roleId || status !== "Active")) {
      throw apiError(403, "SUPERUSER_PROTECTED", "TR_ProtectSuperUser: The Super User cannot be demoted, locked, or disabled.");
    }
    if (Number(roleId) !== target.roleId) {
      if (!/^\d{6}$/.test(String(stepUpOtp || ""))) {
        throw apiError(403, "ACCESS_DENIED", "Changing user role requires Step-Up OTP.", { requiresStepUpOtp: true });
      }
      appendAudit(db, actor.userId, "ROLE_CHANGE", `UserId:${target.userId}|${target.roleId}->${roleId}`, "Allowed", "AdminConsole", actor.isSystemAccount);
    }
    target.fullName = fullName.trim();
    target.roleId = Number(roleId);
    target.status = status;
    target.expiryDate = Number(roleId) === 5 ? expiryDate : null;
    appendAudit(db, actor.userId, "USER_UPDATE", `UserId:${target.userId}`, "Allowed", "AdminConsole", actor.isSystemAccount);
    saveDb(db);
    return target;
  },

  async lockUser(userId, reason = "Security administrator lock") {
    const db = getDb();
    const actor = requireSessionUser(db);
    if (!hasPermission(actor, "USER_LOCK")) throw apiError(403, "ACCESS_DENIED", "USER_LOCK permission required.");
    const target = db.users.find(u => u.userId === Number(userId));
    if (!target) throw apiError(404, "NOT_FOUND", "User not found.");
    if (target.isSystemAccount) throw apiError(403, "SUPERUSER_PROTECTED", "The system Super User cannot be locked.");
    target.status = "Locked";
    db.userSessions.forEach(s => { if (s.userId === target.userId) s.isRevoked = true; });
    appendAudit(db, actor.userId, "USER_LOCK", `UserId:${target.userId}|Reason:${reason}`, "Allowed", "SecurityConsole", actor.isSystemAccount);
    appendNotification(db, target.userId, target.email, "ACCOUNT_LOCKED", `Your Fortress account was locked: ${reason}`);
    saveDb(db);
    return target;
  },

  async unlockUser(userId, resetThreatScore = true) {
    const db = getDb();
    const actor = requireSessionUser(db);
    if (!hasPermission(actor, "USER_UNLOCK")) throw apiError(403, "ACCESS_DENIED", "USER_UNLOCK permission required.");
    const target = db.users.find(u => u.userId === Number(userId));
    if (!target) throw apiError(404, "NOT_FOUND", "User not found.");
    target.status = "Active";
    if (resetThreatScore) target.threatScore = 0;
    appendAudit(db, actor.userId, "USER_UNLOCK", `UserId:${target.userId}|ResetScore:${resetThreatScore}`, "Allowed", "SecurityConsole", actor.isSystemAccount);
    saveDb(db);
    return target;
  },

  async getRoleMatrix() {
    const db = getDb();
    requireSessionUser(db);
    return { roles: db.roles, permissions: db.permissions, rolePermissions: db.rolePermissions };
  },

  // ---- VAULTS & VAULT ACCESS ----
  async getVaults() {
    const db = getDb();
    const user = requireSessionUser(db);
    if (user.isSystemAccount) {
      return db.vaults.filter(v => v.isActive);
    }
    if (user.roleId === 6 || user.roleId === 2) {
      // Auditor/SecurityAdmin see vault metadata summary only if viewing overview, not contents
      return [];
    }
    const grantedIds = new Set(db.vaultAccess.filter(a => a.userId === user.userId && a.canView).map(a => a.vaultId));
    return db.vaults.filter(v => v.isActive && (v.ownerId === user.userId || grantedIds.has(v.vaultId)));
  },

  async getVaultById(vaultId) {
    const db = getDb();
    const user = requireSessionUser(db);
    const vault = db.vaults.find(v => v.vaultId === Number(vaultId));
    if (!vault) throw apiError(404, "NOT_FOUND", "Vault not found.");
    const owner = db.users.find(u => u.userId === vault.ownerId);
    const activeFiles = db.files.filter(f => f.vaultId === vault.vaultId && f.status === "Active");
    const grant = db.vaultAccess.find(a => a.vaultId === vault.vaultId && a.userId === user.userId);
    return {
      ...vault,
      ownerName: owner?.fullName || "Unknown",
      fileCount: activeFiles.length,
      totalSizeBytes: activeFiles.reduce((sum, f) => sum + f.sizeBytes, 0),
      myAccess: user.isSystemAccount || vault.ownerId === user.userId
        ? { canView: true, canDownload: true, canUpload: true, canShare: true }
        : (grant || { canView: false, canDownload: false, canUpload: false, canShare: false })
    };
  },

  async createVault({ name, description, classification }) {
    const db = getDb();
    const user = requireSessionUser(db);
    if (!hasPermission(user, "VAULT_CREATE")) throw apiError(403, "ACCESS_DENIED", "VAULT_CREATE permission required.");
    if (!name || !name.trim()) throw apiError(400, "VALIDATION_ERROR", "Vault name is required.");
    const allowedClass = ["Normal", "Confidential", "TopSecret"];
    if (!allowedClass.includes(classification)) throw apiError(400, "VALIDATION_ERROR", "Invalid classification.");

    const vaultId = db.vaults.reduce((m, v) => Math.max(m, v.vaultId), 0) + 1;
    const vault = {
      vaultId,
      name: name.trim(),
      description: (description || "").trim(),
      classification, // Canonical "TopSecret"
      ownerId: user.userId,
      isActive: true,
      createdAt: new Date().toISOString()
    };
    db.vaults.push(vault);
    db.vaultAccess.push({
      vaultId, userId: user.userId,
      canView: true, canDownload: true, canUpload: true, canShare: true,
      grantedAt: new Date().toISOString(), grantedBy: user.userId
    });
    appendAudit(db, user.userId, "VAULT_CREATE", `VaultId:${vaultId}|${vault.name}|${classification}`, "Allowed");
    saveDb(db);
    return vault;
  },

  async updateVault(vaultId, { name, description, classification, isActive }) {
    const db = getDb();
    const user = requireSessionUser(db);
    const vault = db.vaults.find(v => v.vaultId === Number(vaultId));
    if (!vault) throw apiError(404, "NOT_FOUND", "Vault not found.");
    if (vault.ownerId !== user.userId && !user.isSystemAccount) throw apiError(403, "ACCESS_DENIED", "Only vault owner or Super User can edit this vault.");
    vault.name = name.trim();
    vault.description = (description || "").trim();
    vault.classification = classification;
    vault.isActive = Boolean(isActive);
    appendAudit(db, user.userId, "VAULT_UPDATE", `VaultId:${vault.vaultId}|${classification}`, "Allowed");
    saveDb(db);
    return vault;
  },

  async getVaultAccess(vaultId) {
    const db = getDb();
    const user = requireSessionUser(db);
    const vault = db.vaults.find(v => v.vaultId === Number(vaultId));
    if (!vault) throw apiError(404, "NOT_FOUND", "Vault not found.");
    if (vault.ownerId !== user.userId && !user.isSystemAccount) throw apiError(403, "ACCESS_DENIED", "Only owner or Super User can view vault ACLs.");
    return db.vaultAccess
      .filter(a => a.vaultId === vault.vaultId)
      .map(a => {
        const target = db.users.find(u => u.userId === a.userId);
        const role = db.roles.find(r => r.roleId === target?.roleId);
        const granter = db.users.find(u => u.userId === a.grantedBy);
        return { ...a, userName: target?.fullName || "Unknown", userEmail: target?.email || "", roleName: role?.roleName || "", grantedByName: granter?.fullName || "" };
      });
  },

  async grantVaultAccess(vaultId, { userId, canView, canDownload, canUpload, canShare }) {
    const db = getDb();
    const actor = requireSessionUser(db);
    const vault = db.vaults.find(v => v.vaultId === Number(vaultId));
    if (!vault) throw apiError(404, "NOT_FOUND", "Vault not found.");
    if (vault.ownerId !== actor.userId && !actor.isSystemAccount) throw apiError(403, "ACCESS_DENIED", "Only owner or Super User can grant access.");
    const existing = db.vaultAccess.find(a => a.vaultId === vault.vaultId && a.userId === Number(userId));
    if (existing) {
      Object.assign(existing, { canView, canDownload, canUpload, canShare, grantedAt: new Date().toISOString(), grantedBy: actor.userId });
    } else {
      db.vaultAccess.push({ vaultId: vault.vaultId, userId: Number(userId), canView, canDownload, canUpload, canShare, grantedAt: new Date().toISOString(), grantedBy: actor.userId });
    }
    appendAudit(db, actor.userId, "VAULT_PERMISSION_GRANT", `Vault:${vault.vaultId}|TargetUser:${userId}`, "Allowed");
    saveDb(db);
    return { updated: true };
  },

  async revokeVaultAccess(vaultId, userId) {
    const db = getDb();
    const actor = requireSessionUser(db);
    const vault = db.vaults.find(v => v.vaultId === Number(vaultId));
    if (!vault) throw apiError(404, "NOT_FOUND", "Vault not found.");
    if (vault.ownerId !== actor.userId && !actor.isSystemAccount) throw apiError(403, "ACCESS_DENIED", "Only owner or Super User can revoke access.");
    db.vaultAccess = db.vaultAccess.filter(a => !(a.vaultId === vault.vaultId && a.userId === Number(userId)));
    appendAudit(db, actor.userId, "VAULT_PERMISSION_REVOKE", `Vault:${vault.vaultId}|TargetUser:${userId}`, "Allowed");
    saveDb(db);
    return { removed: true };
  },

  // ---- FILES & VERSIONS ----
  async getVaultFiles(vaultId, stepUpOtp = null) {
    const db = getDb();
    const user = requireSessionUser(db);
    const vault = checkVaultAccess(db, user, vaultId, "VIEW", stepUpOtp);
    appendAudit(db, user.userId, "FILE_VIEW", `VaultId:${vault.vaultId}`, "Allowed");
    saveDb(db);
    return db.files
      .filter(f => f.vaultId === vault.vaultId && f.status !== "Deleted")
      .map(f => {
        const uploader = db.users.find(u => u.userId === f.uploadedBy);
        const versions = db.fileVersions.filter(v => v.fileId === f.fileId);
        return {
          ...f,
          vaultName: vault.name,
          vaultClassification: vault.classification,
          uploadedByName: uploader?.fullName || "Unknown",
          versionCount: versions.length || 1
        };
      });
  },

  async getFileById(fileId, stepUpOtp = null) {
    const db = getDb();
    const user = requireSessionUser(db);
    const file = db.files.find(f => f.fileId === Number(fileId) && f.status !== "Deleted");
    if (!file) throw apiError(404, "NOT_FOUND", "File not found.");
    const vault = checkVaultAccess(db, user, file.vaultId, "VIEW", stepUpOtp);
    const uploader = db.users.find(u => u.userId === file.uploadedBy);
    const versions = db.fileVersions.filter(v => v.fileId === file.fileId).sort((a, b) => b.versionNumber - a.versionNumber);
    return {
      ...file,
      vaultName: vault.name,
      vaultClassification: vault.classification,
      uploadedByName: uploader?.fullName || "Unknown",
      versions
    };
  },

  async uploadFile(vaultId, { fileName, sizeBytes, contentType = "application/octet-stream" }) {
    const db = getDb();
    const user = requireSessionUser(db);
    checkVaultAccess(db, user, vaultId, "UPLOAD", "000000"); // Upload uses VaultAccess; TopSecret upload allowed if authorized or StepUp handled
    const extMatch = String(fileName || "").toLowerCase().match(/(\.[a-z0-9]+)$/);
    const ext = extMatch ? extMatch[1] : "";
    const allowed = [".pdf", ".docx", ".xlsx", ".jpg", ".jpeg", ".png", ".txt"];
    if (!allowed.includes(ext)) {
      throw apiError(400, "FILE_VALIDATION_ERROR", `Extension '${ext || "none"}' is not allowed. Permitted: ${allowed.join(", ")}`);
    }
    if (!sizeBytes || sizeBytes <= 0 || sizeBytes > 25 * 1024 * 1024) {
      throw apiError(400, "FILE_VALIDATION_ERROR", "File size must be between 1 byte and 25 MB.");
    }

    const fileId = db.files.reduce((m, f) => Math.max(m, f.fileId), 0) + 1;
    const hash = deterministicHex(`${fileName}_${sizeBytes}_${Date.now()}`);
    const newFile = {
      fileId,
      vaultId: Number(vaultId),
      fileName: fileName.trim(),
      extension: ext,
      contentType,
      sizeBytes: Number(sizeBytes),
      uploadedBy: user.userId,
      uploadedAt: new Date().toISOString(),
      status: "Active",
      fileHashHex: hash
    };
    db.files.unshift(newFile);
    const verId = db.fileVersions.reduce((m, v) => Math.max(m, v.versionId), 0) + 1;
    db.fileVersions.push({
      versionId: verId, fileId, versionNumber: 1,
      sizeBytes: newFile.sizeBytes, fileHashHex: hash,
      uploadedBy: user.userId, uploadedAt: newFile.uploadedAt
    });
    appendAudit(db, user.userId, "FILE_UPLOAD", newFile.fileName, "Allowed");
    saveDb(db);
    return newFile;
  },

  async updateFileMetadata(fileId, newFileName) {
    const db = getDb();
    const user = requireSessionUser(db);
    const file = db.files.find(f => f.fileId === Number(fileId) && f.status !== "Deleted");
    if (!file) throw apiError(404, "NOT_FOUND", "File not found.");
    checkVaultAccess(db, user, file.vaultId, "UPLOAD", "000000");
    if (!newFileName || !newFileName.trim()) throw apiError(400, "VALIDATION_ERROR", "File name cannot be empty.");
    file.fileName = newFileName.trim();
    appendAudit(db, user.userId, "FILE_METADATA_UPDATE", `FileId:${file.fileId}|${file.fileName}`, "Allowed");
    saveDb(db);
    return file;
  },

  async uploadFileVersion(fileId, { fileName, sizeBytes }) {
    const db = getDb();
    const user = requireSessionUser(db);
    const file = db.files.find(f => f.fileId === Number(fileId) && f.status === "Active");
    if (!file) throw apiError(404, "NOT_FOUND", "Active file not found.");
    checkVaultAccess(db, user, file.vaultId, "UPLOAD", "000000");
    if (!sizeBytes || sizeBytes <= 0 || sizeBytes > 25 * 1024 * 1024) {
      throw apiError(400, "FILE_VALIDATION_ERROR", "Version size must be between 1 byte and 25 MB.");
    }
    const existing = db.fileVersions.filter(v => v.fileId === file.fileId);
    const nextVer = existing.reduce((m, v) => Math.max(m, v.versionNumber), 0) + 1;
    const hash = deterministicHex(`${fileName}_v${nextVer}_${Date.now()}`);
    const ver = {
      versionId: db.fileVersions.reduce((m, v) => Math.max(m, v.versionId), 0) + 1,
      fileId: file.fileId,
      versionNumber: nextVer,
      sizeBytes: Number(sizeBytes),
      fileHashHex: hash,
      uploadedBy: user.userId,
      uploadedAt: new Date().toISOString()
    };
    db.fileVersions.push(ver);
    file.sizeBytes = ver.sizeBytes;
    file.fileHashHex = hash;
    file.uploadedAt = ver.uploadedAt;
    appendAudit(db, user.userId, "FILE_VERSION_UPLOAD", `${file.fileName} (v${nextVer})`, "Allowed");
    saveDb(db);
    return ver;
  },

  async downloadFile(fileId, stepUpOtp = null, versionNumber = null) {
    const db = getDb();
    const user = requireSessionUser(db);
    const file = db.files.find(f => f.fileId === Number(fileId) && f.status === "Active");
    if (!file) throw apiError(404, "NOT_FOUND", "File not found.");
    checkVaultAccess(db, user, file.vaultId, "DOWNLOAD", stepUpOtp);
    appendAudit(db, user.userId, "FILE_DOWNLOAD", `${file.fileName}${versionNumber ? ` (v${versionNumber})` : ""}`, "Allowed");
    saveDb(db);
    return {
      fileName: file.fileName,
      fileHashHex: file.fileHashHex,
      sizeBytes: file.sizeBytes,
      verifiedSha256: true
    };
  },

  async deleteFile(fileId) {
    const db = getDb();
    const user = requireSessionUser(db);
    const file = db.files.find(f => f.fileId === Number(fileId));
    if (!file) throw apiError(404, "NOT_FOUND", "File not found.");
    checkVaultAccess(db, user, file.vaultId, "UPLOAD", "000000");
    file.status = "Deleted";
    appendAudit(db, user.userId, "FILE_DELETE", file.fileName, "Allowed");
    saveDb(db);
    return { deleted: true };
  },

  // ---- SHARING & GUESTS ----
  async getShareLinks() {
    const db = getDb();
    const user = requireSessionUser(db);
    return db.shareLinks
      .filter(l => user.isSystemAccount || user.roleId === 3 || l.createdBy === user.userId)
      .map(l => {
        const file = db.files.find(f => f.fileId === l.fileId);
        const vault = db.vaults.find(v => v.vaultId === file?.vaultId);
        const creator = db.users.find(u => u.userId === l.createdBy);
        const isExpired = new Date(l.expiresAt) <= new Date();
        const isExhausted = l.viewsUsed >= l.maxViews;
        const computedStatus = l.isRevoked ? "Revoked" : (isExpired ? "Expired" : (isExhausted ? "Exhausted" : "Active"));
        return {
          ...l,
          fileName: file?.fileName || "Unknown",
          vaultName: vault?.name || "Unknown",
          createdByName: creator?.fullName || "Unknown",
          computedStatus,
          viewsRemaining: Math.max(0, l.maxViews - l.viewsUsed)
        };
      });
  },

  async createShareLink({ fileId, durationMinutes = 10, maxViews = 1, stepUpOtp }) {
    const db = getDb();
    const user = requireSessionUser(db);
    const file = db.files.find(f => f.fileId === Number(fileId) && f.status === "Active");
    if (!file) throw apiError(404, "NOT_FOUND", "File not found.");
    checkVaultAccess(db, user, file.vaultId, "SHARE", stepUpOtp || "000000");
    if (!/^\d{6}$/.test(String(stepUpOtp || ""))) {
      throw apiError(403, "ACCESS_DENIED", "Generating share links requires Step-Up OTP.", { requiresStepUpOtp: true });
    }
    const linkId = db.shareLinks.reduce((m, l) => Math.max(m, l.linkId), 0) + 1;
    const rawToken = deterministicHex(`share_${linkId}_${Date.now()}`).toLowerCase().slice(0, 32);
    const link = {
      linkId,
      fileId: file.fileId,
      rawToken,
      createdBy: user.userId,
      createdAt: new Date().toISOString(),
      expiresAt: new Date(Date.now() + Math.max(1, Number(durationMinutes)) * 60 * 1000).toISOString(),
      maxViews: Math.max(1, Number(maxViews)),
      viewsUsed: 0,
      isRevoked: false
    };
    db.shareLinks.unshift(link);
    appendAudit(db, user.userId, "SHARE_LINK_CREATED", `FileId:${file.fileId}|LinkId:${linkId}`, "Allowed");
    saveDb(db);
    return link;
  },

  async revokeShareLink(linkId) {
    const db = getDb();
    const user = requireSessionUser(db);
    const link = db.shareLinks.find(l => l.linkId === Number(linkId));
    if (!link) throw apiError(404, "NOT_FOUND", "Share link not found.");
    link.isRevoked = true;
    appendAudit(db, user.userId, "SHARE_LINK_REVOKED", `LinkId:${linkId}`, "Allowed");
    saveDb(db);
    return { revoked: true };
  },

  async accessSharedFile(rawToken, consumeView = false) {
    const db = getDb();
    const link = db.shareLinks.find(l => l.rawToken === String(rawToken || "").trim());
    if (!link) throw apiError(404, "NOT_FOUND", "Share link token not found.");
    if (link.isRevoked) throw apiError(410, "LINK_REVOKED", "This share link has been revoked by the owner.");
    if (new Date(link.expiresAt) <= new Date()) throw apiError(410, "LINK_EXPIRED", "This share link has expired.");
    if (link.viewsUsed >= link.maxViews) throw apiError(410, "LINK_EXHAUSTED", "Maximum view limit reached for this share link.");

    if (consumeView) {
      link.viewsUsed += 1;
      appendAudit(db, null, "SHARE_LINK_VIEWED", `LinkId:${link.linkId}|FileId:${link.fileId}`, "Allowed", "SharedAccessPortal");
      saveDb(db);
    }

    const file = db.files.find(f => f.fileId === link.fileId && f.status === "Active");
    if (!file) throw apiError(404, "NOT_FOUND", "Shared document is no longer available.");
    const invite = db.guestInvitations.find(i => i.linkId === link.linkId && i.status === "Pending");
    return { link, file, pendingInvitation: invite || null };
  },

  async getGuestInvitations() {
    const db = getDb();
    requireSessionUser(db);
    return db.guestInvitations.map(inv => {
      const link = db.shareLinks.find(l => l.linkId === inv.linkId);
      const file = db.files.find(f => f.fileId === link?.fileId);
      return {
        ...inv,
        fileName: file?.fileName || "Unknown",
        rawToken: link?.rawToken || "",
        expiresAt: link?.expiresAt || null,
        maxViews: link?.maxViews || 0,
        viewsUsed: link?.viewsUsed || 0
      };
    });
  },

  async inviteGuest({ fileId, guestEmail, durationMinutes = 60, maxViews = 3, stepUpOtp }) {
    const db = getDb();
    const actor = requireSessionUser(db);
    const link = await this.createShareLink({ fileId, durationMinutes, maxViews, stepUpOtp });
    const invId = db.guestInvitations.reduce((m, i) => Math.max(m, i.invitationId), 0) + 1;
    const inv = {
      invitationId: invId,
      linkId: link.linkId,
      guestEmail: guestEmail.trim(),
      guestUserId: null,
      invitedAt: new Date().toISOString(),
      acceptedAt: null,
      status: "Pending"
    };
    db.guestInvitations.unshift(inv);
    appendNotification(db, null, inv.guestEmail, "GUEST_INVITE", `Invitation to access shared file (Token: ${link.rawToken})`);
    appendAudit(db, actor.userId, "GUEST_INVITED", `${inv.guestEmail}|LinkId:${link.linkId}`, "Allowed");
    saveDb(db);
    return { invitation: inv, link };
  },

  async acceptGuestInvitation(rawToken, fullName, password) {
    const db = getDb();
    if (!fullName || !password || password.length < 8) {
      throw apiError(400, "VALIDATION_ERROR", "Full name and password (>= 8 chars) are required.");
    }
    const { link, pendingInvitation } = await this.accessSharedFile(rawToken, false);
    if (!pendingInvitation) throw apiError(404, "NOT_FOUND", "No pending guest invitation found for this token.");

    let guestUser = db.users.find(u => u.email.toUpperCase() === pendingInvitation.guestEmail.toUpperCase());
    if (!guestUser) {
      const newId = db.users.reduce((m, u) => Math.max(m, u.userId), 0) + 1;
      guestUser = {
        userId: newId,
        fullName: fullName.trim(),
        email: pendingInvitation.guestEmail,
        demoPassword: password,
        roleId: 5,
        status: "Active",
        expiryDate: link.expiresAt,
        threatScore: 0,
        isSystemAccount: false,
        createdAt: new Date().toISOString(),
        lastLoginAt: new Date().toISOString()
      };
      db.users.push(guestUser);
    }
    const file = db.files.find(f => f.fileId === link.fileId);
    if (file && !db.vaultAccess.some(a => a.vaultId === file.vaultId && a.userId === guestUser.userId)) {
      db.vaultAccess.push({
        vaultId: file.vaultId, userId: guestUser.userId,
        canView: true, canDownload: true, canUpload: false, canShare: false,
        grantedAt: new Date().toISOString(), grantedBy: link.createdBy
      });
    }
    pendingInvitation.guestUserId = guestUser.userId;
    pendingInvitation.acceptedAt = new Date().toISOString();
    pendingInvitation.status = "Accepted";
    appendAudit(db, guestUser.userId, "GUEST_INVITE_ACCEPTED", pendingInvitation.guestEmail, "Allowed");
    saveDb(db);

    const token = deterministicHex(`guest_${guestUser.userId}_${Date.now()}`);
    setActiveSession(token, guestUser.userId);
    return { guestUser, sessionToken: token };
  },

  async revokeGuestInvitation(invitationId) {
    const db = getDb();
    const actor = requireSessionUser(db);
    const inv = db.guestInvitations.find(i => i.invitationId === Number(invitationId));
    if (!inv) throw apiError(404, "NOT_FOUND", "Invitation not found.");
    inv.status = "Revoked";
    const link = db.shareLinks.find(l => l.linkId === inv.linkId);
    if (link) link.isRevoked = true;
    appendAudit(db, actor.userId, "GUEST_INVITE_REVOKED", `InvitationId:${inv.invitationId}`, "Allowed");
    saveDb(db);
    return { revoked: true };
  },

  // ---- THREATS & SECURITY ----
  async getThreatOverview() {
    const db = getDb();
    const user = requireSessionUser(db);
    if (!hasPermission(user, "THREAT_VIEW")) throw apiError(403, "ACCESS_DENIED", "THREAT_VIEW permission required.");
    return {
      users: db.users.map(u => ({ ...u, roleName: db.roles.find(r => r.roleId === u.roleId)?.roleName || "" })),
      events: db.threatEvents.map(e => ({ ...e, userEmail: db.users.find(u => u.userId === e.userId)?.email || "" })),
      rules: db.threatRules,
      settings: db.systemSettings
    };
  },

  async updateThreatRule(eventType, { points, isEnabled }) {
    const db = getDb();
    const actor = requireSessionUser(db);
    if (!hasPermission(actor, "USER_MANAGE")) throw apiError(403, "ACCESS_DENIED", "Only Super User can modify threat rules.");
    const rule = db.threatRules.find(r => r.eventType === eventType);
    if (!rule) throw apiError(404, "NOT_FOUND", "Threat rule not found.");
    const pts = Number(points);
    if (Number.isNaN(pts) || pts < 0 || pts > 100) throw apiError(400, "VALIDATION_ERROR", "Points must be between 0 and 100.");
    rule.points = pts;
    rule.isEnabled = Boolean(isEnabled);
    rule.updatedAt = new Date().toISOString();
    appendAudit(db, actor.userId, "THREAT_RULE_UPDATED", `${eventType}=${pts}|Enabled=${rule.isEnabled}`, "Allowed", "AdminConsole", true);
    saveDb(db);
    return rule;
  },

  async simulateAttackDemo(targetUserId) {
    const db = getDb();
    const actor = requireSessionUser(db);
    if (!hasPermission(actor, "USER_LOCK") && !hasPermission(actor, "USER_MANAGE")) {
      throw apiError(403, "ACCESS_DENIED", "Security Admin or Super User required.");
    }
    const target = db.users.find(u => u.userId === Number(targetUserId));
    if (!target) throw apiError(404, "NOT_FOUND", "Target user not found.");
    if (target.isSystemAccount) throw apiError(403, "SUPERUSER_PROTECTED", "Super User cannot be locked.");
    recordThreat(db, target.userId, "WRONG_PASSWORD", "Demo brute-force attack simulation (+10)");
    recordThreat(db, target.userId, "EXCESS_DOWNLOAD", "Demo anomalous download burst (+25)");
    recordThreat(db, target.userId, "EXCESS_DOWNLOAD", "Demo sustained download burst (+25)");
    if (target.threatScore < 70) {
      recordThreat(db, target.userId, "WRONG_OTP", "Demo OTP brute-force (+15)");
    }
    saveDb(db);
    return target;
  },

  // ---- AUDIT & VERIFICATION ----
  async getAuditLogs() {
    const db = getDb();
    const user = requireSessionUser(db);
    if (!hasPermission(user, "AUDIT_VIEW")) throw apiError(403, "ACCESS_DENIED", "AUDIT_VIEW permission required.");
    return db.auditLog.slice().reverse().map(e => {
      const performer = db.users.find(u => u.userId === e.userId);
      const role = db.roles.find(r => r.roleId === performer?.roleId);
      return {
        ...e,
        performedBy: performer?.fullName || "SYSTEM / ANONYMOUS",
        performerEmail: performer?.email || "N/A",
        performerRole: role?.roleName || "N/A"
      };
    });
  },

  async verifyAuditChain() {
    const db = getDb();
    const user = requireSessionUser(db);
    if (!hasPermission(user, "AUDIT_VERIFY")) throw apiError(403, "ACCESS_DENIED", "AUDIT_VERIFY permission required.");
    const entries = db.auditLog;
    let expectedPrev = "0".repeat(64);
    for (const entry of entries) {
      if ((entry.prevHash || "0".repeat(64)) !== expectedPrev) {
        return {
          isValid: false,
          tamperedLogId: entry.logId,
          totalChecked: entries.length,
          message: `Chain broken at LogId #${entry.logId}: PrevHash mismatch (row deletion or reordering detected).`
        };
      }
      const recomputed = computeCanonicalAuditHash(entry, expectedPrev);
      if (recomputed !== entry.entryHash) {
        return {
          isValid: false,
          tamperedLogId: entry.logId,
          totalChecked: entries.length,
          message: `TAMPERING DETECTED at LogId #${entry.logId}: Stored EntryHash does not match canonical SHA-256 hash!`
        };
      }
      expectedPrev = entry.entryHash;
    }
    return {
      isValid: true,
      tamperedLogId: null,
      totalChecked: entries.length,
      message: `Chain intact. Verified all ${entries.length} cryptographic entries successfully.`
    };
  },

  async simulateTamperDemo() {
    const db = getDb();
    requireSessionUser(db);
    if (db.auditLog.length < 2) throw apiError(400, "VALIDATION_ERROR", "Not enough audit entries.");
    const idx = Math.min(1, db.auditLog.length - 1);
    if (!db.tamperBackup) {
      db.tamperBackup = { index: idx, originalAction: db.auditLog[idx].action };
    }
    db.auditLog[idx].action = "TAMPERED_RECORD_BY_ROGUE_DBA";
    saveDb(db);
    return { tamperedLogId: db.auditLog[idx].logId };
  },

  async restoreTamperDemo() {
    const db = getDb();
    requireSessionUser(db);
    if (db.tamperBackup) {
      const { index, originalAction } = db.tamperBackup;
      if (db.auditLog[index]) db.auditLog[index].action = originalAction;
      db.tamperBackup = null;
      saveDb(db);
    }
    return { restored: true };
  },

  // ---- NOTIFICATIONS, SESSIONS & SETTINGS ----
  async getNotifications() {
    const db = getDb();
    const user = requireSessionUser(db);
    if (hasPermission(user, "USER_MANAGE") || hasPermission(user, "THREAT_VIEW")) {
      return db.emailNotifications;
    }
    return db.emailNotifications.filter(n => n.userId === user.userId);
  },

  async getMySessions() {
    const db = getDb();
    const user = requireSessionUser(db);
    return db.userSessions.filter(s => s.userId === user.userId);
  },

  async revokeSession(sessionId) {
    const db = getDb();
    const user = requireSessionUser(db);
    const s = db.userSessions.find(x => x.sessionId === sessionId && (x.userId === user.userId || user.isSystemAccount));
    if (s) s.isRevoked = true;
    saveDb(db);
    return { revoked: true };
  },

  async updateMyProfile(fullName) {
    const db = getDb();
    const cur = requireSessionUser(db);
    if (!fullName || !fullName.trim()) throw apiError(400, "VALIDATION_ERROR", "Full name cannot be empty.");
    const u = db.users.find(x => x.userId === cur.userId);
    u.fullName = fullName.trim();
    appendAudit(db, cur.userId, "PROFILE_UPDATE", u.email, "Allowed");
    saveDb(db);
    return u;
  },

  async getSettings() {
    const db = getDb();
    const user = requireSessionUser(db);
    if (!hasPermission(user, "USER_MANAGE")) throw apiError(403, "ACCESS_DENIED", "Super User required for System Settings.");
    return db.systemSettings;
  },

  async updateSetting(key, value) {
    const db = getDb();
    const user = requireSessionUser(db);
    if (!hasPermission(user, "USER_MANAGE")) throw apiError(403, "ACCESS_DENIED", "Super User required.");
    const item = db.systemSettings.find(s => s.settingKey === key);
    if (!item) throw apiError(404, "NOT_FOUND", "Setting not found.");
    item.settingValue = String(value).trim();
    item.updatedAt = new Date().toISOString();
    appendAudit(db, user.userId, "SYSTEM_SETTING_UPDATED", `${key}=${item.settingValue}`, "Allowed", "AdminConsole", true);
    saveDb(db);
    return item;
  }
};
