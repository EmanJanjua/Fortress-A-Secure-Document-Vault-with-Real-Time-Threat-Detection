// Fortress Frontend API Service Layer — Live ASP.NET Core Web API Client

import {
  getSessionToken,
  setActiveSession,
  clearSession,
  getCurrentUser
} from "./auth.js";

const API_BASE_KEY = "fortress_api_base_url";
const DEFAULT_API_BASE = (typeof window !== "undefined" && window.location && window.location.protocol.startsWith("http"))
  ? (window.location.port === "5500" ? "http://127.0.0.1:5199/api" : `${window.location.origin}/api`)
  : "http://127.0.0.1:5199/api";

export function getApiConfig() {
  const baseUrl = (typeof window !== "undefined" && window.FORTRESS_API_BASE_URL)
    || (typeof localStorage !== "undefined" && localStorage.getItem(API_BASE_KEY))
    || DEFAULT_API_BASE;
  return { mode: "live", baseUrl: baseUrl.replace(/\/+$/, "") };
}

export function setApiMode(_mode, baseUrl = null) {
  if (typeof localStorage === "undefined") return;
  if (baseUrl) localStorage.setItem(API_BASE_KEY, baseUrl.replace(/\/+$/, ""));
}

function apiError(status, errorCode, message, details = {}) {
  const err = new Error(message);
  err.status = status;
  err.errorCode = errorCode;
  err.details = details;
  return err;
}

async function liveRequest(path, { method = "GET", body = null, headers = {}, isFormData = false, responseType = "json" } = {}) {
  const { baseUrl } = getApiConfig();
  const token = getSessionToken();
  const reqHeaders = { ...headers };
  if (token) reqHeaders["Authorization"] = `Bearer ${token}`;
  if (!isFormData && body !== null) reqHeaders["Content-Type"] = "application/json";

  const res = await fetch(`${baseUrl}${path}`, {
    method,
    headers: reqHeaders,
    credentials: "include",
    body: isFormData ? body : (body !== null ? JSON.stringify(body) : null)
  });

  if (res.status === 401 && !path.startsWith("/auth/")) {
    clearSession();
  }

  if (!res.ok) {
    let errBody = null;
    try {
      errBody = await res.json();
    } catch { /* non-JSON error body */ }
    throw apiError(
      res.status,
      errBody?.errorCode || "API_ERROR",
      errBody?.message || `API request failed (${res.status})`,
      errBody?.details || {}
    );
  }

  if (responseType === "blob") return res;
  const ct = res.headers.get("content-type") || "";
  return ct.includes("application/json") ? res.json() : res.text();
}

export const api = {
  getApiConfig,
  setApiMode,

  // Auth, OTP & Password Reset
  async getBootstrapStatus() {
    return liveRequest("/auth/bootstrap-status");
  },
  async bootstrapSuperUser({ fullName, systemId, password, notificationEmail = null }) {
    return liveRequest("/auth/bootstrap-superuser", {
      method: "POST",
      body: { fullName, systemId, password, notificationEmail }
    });
  },
  async superUserLogin(systemId, password, deviceName = "DesktopBrowser") {
    const res = await liveRequest("/auth/superuser-login", {
      method: "POST",
      body: { systemId, password, deviceName }
    });
    setActiveSession(res.sessionToken, res.user.userId, res.user);
    return {
      sessionToken: res.sessionToken,
      expiresAt: res.expiresAt,
      mustChangePassword: Boolean(res.mustChangePassword),
      dashboardRoute: res.dashboardRoute,
      user: getCurrentUser()
    };
  },
  async changeInitialPassword(currentPassword, newPassword) {
    const res = await liveRequest("/auth/change-initial-password", {
      method: "POST",
      body: { currentPassword, newPassword }
    });
    const token = getSessionToken();
    if (token && res.user?.userId) setActiveSession(token, res.user.userId, res.user);
    return res;
  },
  async getMe() {
    return liveRequest("/auth/me");
  },
  async login(email, password, deviceName = "DesktopBrowser") {
    return liveRequest("/auth/login", { method: "POST", body: { email, password, deviceName } });
  },
  async verifyLoginOtp(userId, otpCode, deviceName = "DesktopBrowser") {
    const res = await liveRequest("/auth/verify-otp", {
      method: "POST",
      body: { userId: Number(userId), otpCode, purpose: "LOGIN", deviceName }
    });
    setActiveSession(res.sessionToken, res.user.userId, res.user);
    return {
      sessionToken: res.sessionToken,
      expiresAt: res.expiresAt,
      mustChangePassword: Boolean(res.mustChangePassword),
      dashboardRoute: res.dashboardRoute,
      user: getCurrentUser()
    };
  },
  async register(fullName, email, password = null) {
    return liveRequest("/auth/register", { method: "POST", body: { fullName, email, password } });
  },
  async registrationStatus(email = null) {
    return liveRequest("/auth/registration-status", { method: "POST", body: { email } });
  },
  async reissueSetupRecoveryOtp(email) {
    return liveRequest("/auth/setup-token/reissue", { method: "POST", body: { email } });
  },
  async verifySetupRecoveryOtp(email, otpCode) {
    return liveRequest("/auth/setup-token/verify", { method: "POST", body: { email, otpCode } });
  },
  async completeRegistration(email, newPassword, deviceName = "DesktopBrowser") {
    const res = await liveRequest("/auth/complete-registration", {
      method: "POST",
      body: { email, newPassword, deviceName }
    });
    setActiveSession(res.sessionToken, res.user.userId, res.user);
    return {
      sessionToken: res.sessionToken,
      expiresAt: res.expiresAt,
      mustChangePassword: Boolean(res.mustChangePassword),
      dashboardRoute: res.dashboardRoute,
      user: getCurrentUser()
    };
  },
  async changeRequiredPassword(currentPassword, newPassword) {
    const res = await liveRequest("/auth/change-required-password", {
      method: "POST",
      body: { currentPassword, newPassword }
    });
    const token = getSessionToken();
    if (token && res.user?.userId) setActiveSession(token, res.user.userId, res.user);
    return res;
  },
  async changePassword(currentPassword, newPassword) {
    const res = await liveRequest("/auth/change-password", {
      method: "POST",
      body: { currentPassword, newPassword }
    });
    const token = getSessionToken();
    if (token && res.user?.userId) setActiveSession(token, res.user.userId, res.user);
    return res;
  },
  async verifyRegisterOtp(userId, otpCode) {
    return liveRequest("/auth/verify-otp", {
      method: "POST",
      body: { userId: Number(userId), otpCode, purpose: "REGISTER" }
    });
  },
  async requestPasswordReset(email) {
    return liveRequest("/auth/password-reset/request", { method: "POST", body: { email } });
  },
  async confirmPasswordReset(email, otpCode, newPassword) {
    return liveRequest("/auth/password-reset/confirm", { method: "POST", body: { email, otpCode, newPassword } });
  },
  async sendOtp(purpose = "SENSITIVE_ACTION", userId = null, otpChallengeToken = null) {
    return liveRequest("/auth/otp/send", { method: "POST", body: { purpose, userId, otpChallengeToken } });
  },
  async logout() {
    try { await liveRequest("/auth/logout", { method: "POST" }); } catch { /* ignore on expired */ }
    clearSession();
    return { loggedOut: true };
  },

  // Dashboards
  async getDashboard(expectedRoleId = null) {
    const q = expectedRoleId ? `?expectedRoleId=${encodeURIComponent(expectedRoleId)}` : "";
    return liveRequest(`/dashboards/overview${q}`);
  },

  // Users & Roles
  async getUsers() { return liveRequest("/users"); },
  async getPendingUsers() { return liveRequest("/users/pending"); },
  async getUserById(userId) {
    return liveRequest(`/users/${userId}`);
  },
  async createUser({ fullName, email, password, roleId, expiryDate = null }) {
    return liveRequest("/users", { method: "POST", body: { fullName, email, password, roleId: Number(roleId), expiryDate } });
  },
  async updateUser(userId, { fullName, roleId, status, expiryDate, stepUpOtp = null }) {
    return liveRequest(`/users/${userId}`, {
      method: "PUT",
      body: { fullName, roleId: Number(roleId), status, expiryDate, stepUpOtp }
    });
  },
  async approveUser(userId, roleId, stepUpOtp = null) {
    return liveRequest(`/users/${userId}/approve`, {
      method: "POST",
      body: { roleId: Number(roleId), stepUpOtp }
    });
  },
  async rejectUser(userId, reason = null) {
    return liveRequest(`/users/${userId}/reject`, {
      method: "POST",
      body: { reason }
    });
  },
  async activateUser(userId) {
    return liveRequest(`/users/${userId}/activate`, { method: "POST" });
  },
  async deactivateUser(userId) {
    return liveRequest(`/users/${userId}/deactivate`, { method: "POST" });
  },
  async replaceSuperUser(payload) {
    return liveRequest("/users/replace-superuser", { method: "POST", body: payload });
  },
  async lockUser(userId, reason = "Security administrator lock") {
    return liveRequest(`/users/${userId}/lock`, { method: "POST", body: { reason } });
  },
  async unlockUser(userId, resetThreatScore = true) {
    return liveRequest(`/users/${userId}/unlock`, { method: "POST", body: { resetThreatScore } });
  },
  async getRoleMatrix() { return liveRequest("/roles/matrix"); },

  // Vaults & ACL
  async getVaults() { return liveRequest("/vaults"); },
  async getVaultById(vaultId) { return liveRequest(`/vaults/${vaultId}`); },
  async createVault({ name, description, classification }) {
    return liveRequest("/vaults", { method: "POST", body: { name, description, classification } });
  },
  async updateVault(vaultId, { name, description, classification, isActive }) {
    return liveRequest(`/vaults/${vaultId}`, { method: "PUT", body: { name, description, classification, isActive } });
  },
  async getVaultAccess(vaultId) { return liveRequest(`/vaults/${vaultId}/access`); },
  async grantVaultAccess(vaultId, { userId, canView, canDownload, canUpload, canShare, expiresAt = null }) {
    return liveRequest(`/vaults/${vaultId}/access`, {
      method: "POST",
      body: { userId: Number(userId), canView, canDownload, canUpload, canShare, expiresAt }
    });
  },
  async revokeVaultAccess(vaultId, userId) {
    return liveRequest(`/vaults/${vaultId}/access/${userId}`, { method: "DELETE" });
  },

  // Files & Versions
  async getVaultFiles(vaultId, stepUpOtp = null) {
    const headers = stepUpOtp ? { "X-StepUp-Otp": stepUpOtp } : {};
    return liveRequest(`/vaults/${vaultId}/files`, { headers });
  },
  async getFileById(fileId, stepUpOtp = null) {
    const headers = stepUpOtp ? { "X-StepUp-Otp": stepUpOtp } : {};
    return liveRequest(`/files/${fileId}`, { headers });
  },
  async verifyFileIntegrity(fileId, stepUpOtp = null, versionNumber = null) {
    const headers = stepUpOtp ? { "X-StepUp-Otp": stepUpOtp } : {};
    const q = versionNumber ? `?version=${encodeURIComponent(versionNumber)}` : "";
    return liveRequest(`/files/${fileId}/verify${q}`, { headers });
  },
  async uploadFile(vaultId, { rawFile }) {
    if (!rawFile) throw apiError(400, "VALIDATION_ERROR", "Select a file from disk to upload.");
    const form = new FormData();
    form.append("file", rawFile);
    return liveRequest(`/vaults/${vaultId}/files`, { method: "POST", body: form, isFormData: true });
  },
  async updateFileMetadata(fileId, newFileName) {
    return liveRequest(`/files/${fileId}`, { method: "PUT", body: { fileName: newFileName } });
  },
  async uploadFileVersion(fileId, { rawFile }) {
    if (!rawFile) throw apiError(400, "VALIDATION_ERROR", "Select a file from disk to upload.");
    const form = new FormData();
    form.append("file", rawFile);
    return liveRequest(`/files/${fileId}/versions`, { method: "POST", body: form, isFormData: true });
  },
  async downloadFile(fileId, stepUpOtp = null, versionNumber = null) {
    const headers = stepUpOtp ? { "X-StepUp-Otp": stepUpOtp } : {};
    const q = versionNumber ? `?version=${encodeURIComponent(versionNumber)}` : "";
    const res = await liveRequest(`/files/${fileId}/download${q}`, { headers, responseType: "blob" });
    const blob = await res.blob();
    const disp = res.headers.get("content-disposition") || "";
    const match = /filename="?([^";]+)"?/i.exec(disp);
    const fileName = match ? match[1] : `fortress_file_${fileId}`;
    if (typeof document !== "undefined" && typeof URL.createObjectURL === "function") {
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = fileName;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    }
    return { fileName, sizeBytes: blob.size, integrityChecked: true };
  },
  async deleteFile(fileId) {
    return liveRequest(`/files/${fileId}`, { method: "DELETE" });
  },

  // Sharing & Guest Invitations
  async getShareLinks() { return liveRequest("/share-links"); },
  async createShareLink({ fileId, durationMinutes = 10, maxViews = 1, allowDownload = true, requiresOtp = true, stepUpOtp }) {
    const res = await liveRequest("/share-links", {
      method: "POST",
      body: { fileId: Number(fileId), durationMinutes: Number(durationMinutes), maxViews: Number(maxViews), allowDownload, requiresOtp, stepUpOtp }
    });
    return { ...res.link, rawToken: res.rawToken };
  },
  async revokeShareLink(linkId) { return liveRequest(`/share-links/${linkId}`, { method: "DELETE" }); },
  async accessSharedFile(rawToken, consumeView = false) {
    return liveRequest("/share-links/access", { method: "POST", body: { rawToken, consumeView } });
  },
  async getGuestInvitations() { return liveRequest("/guest-invitations"); },
  async inviteGuest({ fileId, guestEmail, durationMinutes = 60, maxViews = 3, stepUpOtp }) {
    const res = await liveRequest("/guest-invitations", {
      method: "POST",
      body: { fileId: Number(fileId), guestEmail, durationMinutes: Number(durationMinutes), maxViews: Number(maxViews), stepUpOtp }
    });
    return { invitation: res.invitation, link: { linkId: res.linkId, expiresAt: res.expiresAt, rawToken: res.rawToken } };
  },
  async acceptGuestInvitation(rawToken, fullName, password) {
    const res = await liveRequest("/guest-invitations/accept", {
      method: "POST",
      body: { rawToken, fullName, password }
    });
    setActiveSession(res.sessionToken, res.guestUser.userId, res.guestUser);
    return res;
  },
  async revokeGuestInvitation(invitationId) {
    return liveRequest(`/guest-invitations/${invitationId}`, { method: "DELETE" });
  },

  // Threats, Audit, Notifications, Sessions & Settings
  async getThreatOverview() { return liveRequest("/threats/overview"); },
  async updateThreatRule(eventType, { points, isEnabled }) {
    return liveRequest(`/threats/rules/${encodeURIComponent(eventType)}`, { method: "PUT", body: { points: Number(points), isEnabled } });
  },
  async getAuditLogs(filters = {}) {
    const qs = new URLSearchParams();
    Object.entries(filters || {}).forEach(([k, v]) => {
      if (v !== null && v !== undefined && v !== "") qs.set(k, String(v));
    });
    const q = qs.toString();
    return liveRequest(`/audit-logs${q ? `?${q}` : ""}`);
  },
  async verifyAuditChain() { return liveRequest("/audit-logs/verify", { method: "POST" }); },
  async getNotifications() { return liveRequest("/notifications"); },
  async getMySessions() { return liveRequest("/sessions"); },
  async revokeSession(sessionId) { return liveRequest(`/sessions/${sessionId}`, { method: "DELETE" }); },
  async updateMyProfile(fullName) {
    const updated = await liveRequest("/users/me", { method: "PUT", body: { fullName } });
    const token = getSessionToken();
    if (token && updated?.userId) setActiveSession(token, updated.userId, updated);
    return updated;
  },
  async getSettings() { return liveRequest("/settings"); },
  async updateSetting(key, value) { return liveRequest(`/settings/${encodeURIComponent(key)}`, { method: "PUT", body: { value: String(value) } }); }
};
