import { api } from "../api.js";
import {
  getCurrentUser,
  setPendingAuth,
  getPendingAuth,
  clearPendingAuth
} from "../auth.js";
import { navigateTo, getRoleDashboardPath, getQueryParam } from "../router.js";
import {
  ICONS,
  esc,
  formatBytes,
  formatUtc,
  showToast,
  bindPasswordToggles
} from "../ui.js";

const PENDING_EMAIL_HINT_KEY = "fortress_pending_reg_email";

const pageType = document.body.dataset.authPage;

document.addEventListener("DOMContentLoaded", () => {
  const backBtn = document.getElementById("auth-back-btn");
  if (backBtn) backBtn.innerHTML = ICONS.back;
  bindPasswordToggles();

  if (pageType === "welcome") initWelcome();
  else if (pageType === "superuser-login") initSuperUserLogin();
  else if (pageType === "login") initLogin();
  else if (pageType === "register") initRegister();
  else if (pageType === "otp") initOtp();
  else if (pageType === "reset") initReset();
  else if (pageType === "shared") initSharedAccess();
});

async function withSubmitting(button, busyText, action) {
  if (!button) return await action();
  const originalHtml = button.innerHTML;
  button.disabled = true;
  button.innerHTML = `<span class="btn-spinner" aria-hidden="true"></span><span>${busyText}</span>`;
  try {
    return await action();
  } finally {
    button.disabled = false;
    button.innerHTML = originalHtml;
  }
}

function bindPasswordStrength(inputId, fillId, labelId) {
  const input = document.getElementById(inputId);
  const fill = document.getElementById(fillId);
  const label = document.getElementById(labelId);
  if (!input || !fill || !label) return;

  input.addEventListener("input", () => {
    const val = input.value;
    if (!val) {
      fill.style.width = "0%";
      fill.style.backgroundColor = "#CBD5E1";
      label.textContent = "Minimum 8 characters. Mix uppercase, numbers, and symbols for strong protection.";
      return;
    }

    let score = 0;
    if (val.length >= 8) score++;
    if (val.length >= 12) score++;
    if (/[A-Z]/.test(val) && /[a-z]/.test(val)) score++;
    if (/\d/.test(val)) score++;
    if (/[^A-Za-z0-9]/.test(val)) score++;

    if (val.length < 8) {
      fill.style.width = "22%";
      fill.style.backgroundColor = "#DC2626";
      label.textContent = "Too short — minimum 8 characters required.";
    } else if (score <= 2) {
      fill.style.width = "48%";
      fill.style.backgroundColor = "#D97706";
      label.textContent = "Fair password — add numbers or symbols to strengthen.";
    } else if (score === 3 || score === 4) {
      fill.style.width = "76%";
      fill.style.backgroundColor = "#2563EB";
      label.textContent = "Good password strength.";
    } else {
      fill.style.width = "100%";
      fill.style.backgroundColor = "#1F7A4C";
      label.textContent = "Strong password.";
    }
  });
}

function detectDeviceLabel() {
  const ua = navigator.userAgent || "";
  let os = "Workstation";
  if (ua.includes("Windows")) os = "Windows";
  else if (ua.includes("Mac OS")) os = "macOS";
  else if (ua.includes("Linux")) os = "Linux";

  let browser = "Browser";
  if (ua.includes("Edg/")) browser = "Edge";
  else if (ua.includes("Chrome/")) browser = "Chrome";
  else if (ua.includes("Firefox/")) browser = "Firefox";
  else if (ua.includes("Safari/")) browser = "Safari";

  return `${browser} (${os})`;
}

function formatOtpPurpose(purpose) {
  switch ((purpose || "").toUpperCase()) {
    case "REGISTER": return "Account Registration";
    case "LOGIN": return "2FA Sign-In";
    case "PASSWORD_RESET": return "Password Recovery";
    case "SENSITIVE_ACTION": return "Top-Secret Elevation";
    default: return purpose || "Security Verification";
  }
}

function initWelcome() {
  const shield = document.getElementById("welcome-shield-icon");
  if (shield) shield.innerHTML = ICONS.shield;

  const user = getCurrentUser();
  if (user) {
    const banner = document.getElementById("active-session-banner");
    const nameEl = document.getElementById("active-session-name");
    if (banner && nameEl) {
      nameEl.textContent = `${user.fullName} (${user.roleName})`;
      banner.classList.remove("hidden");
      document.getElementById("resume-dashboard-btn")?.addEventListener("click", () => {
        navigateTo(getRoleDashboardPath(user.roleId));
      });
    }
  }
}

function initSuperUserLogin() {
  const alertEl = document.getElementById("su-alert");
  const infoEl = document.getElementById("su-info");
  const titleEl = document.getElementById("su-title");
  const subEl = document.getElementById("su-subtitle");
  const bootForm = document.getElementById("su-bootstrap-form");
  const loginForm = document.getElementById("su-login-form");
  const rotateForm = document.getElementById("su-rotate-form");
  const bootBtn = document.getElementById("su-boot-btn");
  const loginBtn = document.getElementById("su-login-btn");
  const rotBtn = document.getElementById("su-rot-btn");

  const showError = msg => {
    alertEl.textContent = msg;
    alertEl.classList.remove("hidden");
  };
  const clearAlerts = () => {
    alertEl.classList.add("hidden");
    infoEl.classList.add("hidden");
  };
  const showRotatePanel = () => {
    bootForm.classList.add("hidden");
    loginForm.classList.add("hidden");
    rotateForm.classList.remove("hidden");
    titleEl.textContent = "Update Super User Password";
    subEl.textContent = "Replace your initial temporary password before opening the dashboard.";
  };

  if (getQueryParam("rotate") === "1" && getCurrentUser()?.isSystemAccount) {
    showRotatePanel();
  } else {
    api.getBootstrapStatus().then(status => {
      if (status?.requiresSetup) {
        loginForm.classList.add("hidden");
        bootForm.classList.remove("hidden");
        titleEl.textContent = "Initial Super User Setup";
        subEl.textContent = "Configure your unique System ID and administrator password.";
      }
    }).catch(() => { /* Keep login form visible if status check fails */ });
  }

  bootForm?.addEventListener("submit", async e => {
    e.preventDefault();
    clearAlerts();
    const fullName = document.getElementById("su-boot-name").value.trim();
    const systemId = document.getElementById("su-boot-sysid").value.trim();
    const notificationEmail = document.getElementById("su-boot-email").value.trim() || null;
    const password = document.getElementById("su-boot-pw").value;
    const confirm = document.getElementById("su-boot-confirm").value;

    if (!fullName || !systemId || password.length < 8) {
      showError("Full name, System ID (4+ chars), and password (minimum 8 characters) are required.");
      return;
    }
    if (password !== confirm) {
      showError("Passwords do not match.");
      return;
    }

    await withSubmitting(bootBtn, "Initializing Super User...", async () => {
      try {
        const res = await api.bootstrapSuperUser({ fullName, systemId, password, notificationEmail });
        bootForm.classList.add("hidden");
        loginForm.classList.remove("hidden");
        titleEl.textContent = "Super User Access";
        subEl.textContent = "Sign in using your protected System ID and password.";
        document.getElementById("su-system-id").value = res.systemId || systemId;
        infoEl.textContent = `Super User initialized (${res.systemId}). Enter your System ID and password to sign in.`;
        infoEl.classList.remove("hidden");
      } catch (err) {
        showError(err.message);
      }
    });
  });

  loginForm?.addEventListener("submit", async e => {
    e.preventDefault();
    clearAlerts();
    const systemId = document.getElementById("su-system-id").value.trim();
    const password = document.getElementById("su-password").value;
    const device = detectDeviceLabel();

    if (!systemId || !password) {
      showError("Please enter both your System ID and password.");
      return;
    }

    await withSubmitting(loginBtn, "Authenticating System ID...", async () => {
      try {
        const res = await api.superUserLogin(systemId, password, device);
        if (res.mustChangePassword) {
          document.getElementById("su-rot-current").value = password;
          showRotatePanel();
          showToast("Please update your initial temporary password.", "warn");
          return;
        }
        navigateTo(res.dashboardRoute || getRoleDashboardPath(res.user.roleId));
      } catch (err) {
        showError(err.message);
      }
    });
  });

  rotateForm?.addEventListener("submit", async e => {
    e.preventDefault();
    clearAlerts();
    const currentPassword = document.getElementById("su-rot-current").value;
    const newPassword = document.getElementById("su-rot-new").value;
    const confirm = document.getElementById("su-rot-confirm").value;

    if (!currentPassword || newPassword.length < 8) {
      showError("Current password and new password (minimum 8 characters) are required.");
      return;
    }
    if (newPassword !== confirm) {
      showError("New passwords do not match.");
      return;
    }

    await withSubmitting(rotBtn, "Saving password...", async () => {
      try {
        const res = await api.changeInitialPassword(currentPassword, newPassword);
        showToast("Super User password updated.", "success");
        navigateTo(res.dashboardRoute || "pages/dashboards/superuser-dashboard.html");
      } catch (err) {
        showError(err.message);
      }
    });
  });
}

function initLogin() {
  const loginForm = document.getElementById("login-form");
  const emailInput = document.getElementById("login-email");
  const pwInput = document.getElementById("login-password");
  const deviceInput = document.getElementById("login-device");
  const alertEl = document.getElementById("login-alert");
  const submitBtn = document.getElementById("login-submit-btn");

  const completePanel = document.getElementById("complete-reg-panel");
  const crAlert = document.getElementById("cr-alert");
  const crStatusBanner = document.getElementById("cr-status-banner");
  const crEmailInput = document.getElementById("cr-email");
  const crCheckBtn = document.getElementById("cr-check-btn");
  const crRecoveryBox = document.getElementById("cr-recovery-box");
  const crReissueBtn = document.getElementById("cr-reissue-btn");
  const crOtpForm = document.getElementById("cr-otp-form");
  const crOtpInput = document.getElementById("cr-otp-input");
  const crOtpVerifyBtn = document.getElementById("cr-otp-verify-btn");
  const crPwForm = document.getElementById("cr-password-form");
  const crSavePwBtn = document.getElementById("cr-save-pw-btn");

  const rotateForm = document.getElementById("login-rotate-form");
  const lrAlert = document.getElementById("lr-alert");
  const lrSaveBtn = document.getElementById("lr-save-btn");

  if (deviceInput && !deviceInput.value.trim()) {
    deviceInput.value = detectDeviceLabel();
  }

  bindPasswordStrength("cr-new-pw", "cr-pw-fill", "cr-pw-label");
  crOtpInput?.addEventListener("input", () => {
    crOtpInput.value = crOtpInput.value.replace(/\D/g, "").slice(0, 6);
  });

  function showSignInView() {
    completePanel?.classList.add("hidden");
    rotateForm?.classList.add("hidden");
    loginForm?.classList.remove("hidden");
  }

  function showCompletePanel() {
    loginForm?.classList.add("hidden");
    rotateForm?.classList.add("hidden");
    completePanel?.classList.remove("hidden");
  }

  function showRotateView() {
    loginForm?.classList.add("hidden");
    completePanel?.classList.add("hidden");
    rotateForm?.classList.remove("hidden");
  }

  function renderRegistrationStatusResult(res, lookedUpEmail) {
    crAlert?.classList.add("hidden");
    crRecoveryBox?.classList.add("hidden");
    crOtpForm?.classList.add("hidden");
    crPwForm?.classList.add("hidden");
    crStatusBanner?.classList.remove("hidden");

    const st = res?.status || "NotFound";
    if (st === "ApprovedPendingPassword" && res.hasValidSetupToken) {
      crStatusBanner.innerHTML = `<strong>Approved!</strong> Assigned Role: <strong>${esc(res.assignedRoleName || "Assigned")}</strong>.<br><span class="form-hint">Enter and confirm your permanent password below to activate your account.</span>`;
      crPwForm?.classList.remove("hidden");
    } else if (st === "ApprovedPendingPassword" && res.needsOtpRecovery) {
      crStatusBanner.innerHTML = `<strong>Account Approved!</strong> Your browser does not hold an active setup cookie (different device or expired 7-day token). Verify your email below to resume setup.`;
      crRecoveryBox?.classList.remove("hidden");
    } else if (st === "PendingApproval") {
      crStatusBanner.innerHTML = `<strong>Email Verified (PendingApproval):</strong> A Super User must review your registration and assign your role before you can set your password.`;
    } else if (st === "PendingVerification") {
      crStatusBanner.innerHTML = `<strong>Email Not Verified:</strong> Please verify your Sign Up OTP code first (re-submit Sign Up to resend a fresh code).`;
    } else if (st === "Rejected") {
      crStatusBanner.innerHTML = `<strong>Registration Declined:</strong> This registration request was rejected by an administrator.`;
    } else if (st === "Active") {
      crStatusBanner.innerHTML = `<strong>Account Active:</strong> Your registration is already complete. Use Regular Sign In with your email and password.`;
      try { localStorage.removeItem(PENDING_EMAIL_HINT_KEY); } catch { /* ignore */ }
    } else if (lookedUpEmail) {
      crStatusBanner.innerHTML = `No pending registration found for <strong>${esc(lookedUpEmail)}</strong>.`;
    } else {
      crStatusBanner?.classList.add("hidden");
    }
  }

  document.getElementById("toggle-complete-reg-btn")?.addEventListener("click", async () => {
    showCompletePanel();
    const hint = localStorage.getItem(PENDING_EMAIL_HINT_KEY) || emailInput?.value.trim() || "";
    if (crEmailInput && hint && !crEmailInput.value) crEmailInput.value = hint;
    try {
      const res = await api.registrationStatus(crEmailInput?.value.trim() || null);
      if (res && res.status && res.status !== "NotFound") {
        renderRegistrationStatusResult(res, crEmailInput?.value.trim() || "");
      }
    } catch { /* user can check manually */ }
  });

  document.getElementById("cr-back-signin-btn")?.addEventListener("click", showSignInView);

  if (getQueryParam("rotate") === "1" && getCurrentUser() && !getCurrentUser().isSystemAccount) {
    showRotateView();
  } else {
    const hint = localStorage.getItem(PENDING_EMAIL_HINT_KEY) || "";
    if (crEmailInput && hint) crEmailInput.value = hint;
    if (getQueryParam("complete") === "1") {
      showCompletePanel();
      api.registrationStatus(hint || null).then(res => {
        if (res && res.status !== "NotFound") renderRegistrationStatusResult(res, hint);
      }).catch(() => { });
    } else if (hint) {
      api.registrationStatus(hint).then(res => {
        if (res && (res.status === "ApprovedPendingPassword" || res.status === "PendingApproval")) {
          showCompletePanel();
          renderRegistrationStatusResult(res, hint);
        }
      }).catch(() => { });
    }
  }

  document.getElementById("cr-status-form")?.addEventListener("submit", async e => {
    e.preventDefault();
    crAlert?.classList.add("hidden");
    const email = crEmailInput.value.trim();
    if (!email) {
      crAlert.textContent = "Enter the email address you used during Sign Up.";
      crAlert.classList.remove("hidden");
      return;
    }
    try { localStorage.setItem(PENDING_EMAIL_HINT_KEY, email); } catch { /* ignore */ }
    await withSubmitting(crCheckBtn, "Checking status...", async () => {
      try {
        const res = await api.registrationStatus(email);
        renderRegistrationStatusResult(res, email);
      } catch (err) {
        crAlert.textContent = err.message;
        crAlert.classList.remove("hidden");
      }
    });
  });

  crReissueBtn?.addEventListener("click", async () => {
    crAlert?.classList.add("hidden");
    const email = crEmailInput.value.trim();
    if (!email) {
      crAlert.textContent = "Enter your email address first.";
      crAlert.classList.remove("hidden");
      return;
    }
    await withSubmitting(crReissueBtn, "Sending verification code...", async () => {
      try {
        await api.reissueSetupRecoveryOtp(email);
        crOtpForm?.classList.remove("hidden");
        if (crOtpInput) { crOtpInput.value = ""; crOtpInput.focus(); }
        showToast("Verification code sent to your registered email.", "info");
      } catch (err) {
        crAlert.textContent = err.message;
        crAlert.classList.remove("hidden");
      }
    });
  });

  crOtpForm?.addEventListener("submit", async e => {
    e.preventDefault();
    crAlert?.classList.add("hidden");
    const email = crEmailInput.value.trim();
    const otp = crOtpInput.value.trim();
    if (!email || !/^\d{6}$/.test(otp)) {
      crAlert.textContent = "Enter your email and 6-digit verification code.";
      crAlert.classList.remove("hidden");
      return;
    }
    await withSubmitting(crOtpVerifyBtn, "Verifying...", async () => {
      try {
        const res = await api.verifySetupRecoveryOtp(email, otp);
        renderRegistrationStatusResult({
          status: res.status,
          assignedRoleName: res.assignedRoleName,
          hasValidSetupToken: true,
          needsOtpRecovery: false
        }, email);
        showToast("Email verified. You can now set your permanent password.", "success");
      } catch (err) {
        crAlert.textContent = err.message;
        crAlert.classList.remove("hidden");
      }
    });
  });

  crPwForm?.addEventListener("submit", async e => {
    e.preventDefault();
    crAlert?.classList.add("hidden");
    const email = crEmailInput.value.trim();
    const pw = document.getElementById("cr-new-pw").value;
    const confirm = document.getElementById("cr-confirm-pw").value;
    if (pw.length < 8) {
      crAlert.textContent = "Permanent password must be at least 8 characters long.";
      crAlert.classList.remove("hidden");
      return;
    }
    if (pw !== confirm) {
      crAlert.textContent = "Passwords do not match.";
      crAlert.classList.remove("hidden");
      return;
    }
    await withSubmitting(crSavePwBtn, "Activating account...", async () => {
      try {
        const session = await api.completeRegistration(email || null, pw, detectDeviceLabel());
        try { localStorage.removeItem(PENDING_EMAIL_HINT_KEY); } catch { /* ignore */ }
        showToast("Registration complete! Opening your dashboard.", "success");
        navigateTo(session.dashboardRoute || getRoleDashboardPath(session.user.roleId));
      } catch (err) {
        crAlert.textContent = err.message;
        crAlert.classList.remove("hidden");
      }
    });
  });

  rotateForm?.addEventListener("submit", async e => {
    e.preventDefault();
    lrAlert?.classList.add("hidden");
    const curr = document.getElementById("lr-current").value;
    const next = document.getElementById("lr-new").value;
    const conf = document.getElementById("lr-confirm").value;
    if (!curr || next.length < 8) {
      lrAlert.textContent = "Current temporary password and new password (8+ chars) are required.";
      lrAlert.classList.remove("hidden");
      return;
    }
    if (next !== conf) {
      lrAlert.textContent = "New passwords do not match.";
      lrAlert.classList.remove("hidden");
      return;
    }
    await withSubmitting(lrSaveBtn, "Updating password...", async () => {
      try {
        const res = await api.changeRequiredPassword(curr, next);
        showToast("Permanent password saved.", "success");
        navigateTo(res.dashboardRoute || getRoleDashboardPath(res.user.roleId));
      } catch (err) {
        lrAlert.textContent = err.message;
        lrAlert.classList.remove("hidden");
      }
    });
  });

  loginForm?.addEventListener("submit", async e => {
    e.preventDefault();
    alertEl.classList.add("hidden");
    const email = emailInput.value.trim();
    const password = pwInput.value;
    const device = deviceInput?.value.trim() || detectDeviceLabel();

    if (!email || !password) {
      alertEl.textContent = "Please enter both your email address and password.";
      alertEl.classList.remove("hidden");
      return;
    }

    await withSubmitting(submitBtn, "Sending verification code...", async () => {
      try {
        const res = await api.login(email, password, device);
        setPendingAuth({
          purpose: "LOGIN",
          userId: res.userId,
          email: res.email,
          deviceName: device,
          otpChallengeToken: res.otpChallengeToken
        });
        navigateTo("pages/auth/otp-verification.html");
      } catch (err) {
        alertEl.textContent = err.message;
        alertEl.classList.remove("hidden");
      }
    });
  });
}

function initRegister() {
  const alertEl = document.getElementById("reg-alert");
  const submitBtn = document.getElementById("reg-submit-btn");

  document.getElementById("register-form")?.addEventListener("submit", async e => {
    e.preventDefault();
    alertEl.classList.add("hidden");
    const fullName = document.getElementById("reg-fullname").value.trim();
    const email = document.getElementById("reg-email").value.trim();

    if (!fullName || !email || !email.includes("@")) {
      alertEl.textContent = "Full name and a valid email address are required.";
      alertEl.classList.remove("hidden");
      return;
    }

    await withSubmitting(submitBtn, "Sending verification OTP...", async () => {
      try {
        const res = await api.register(fullName, email, null);
        try { localStorage.setItem(PENDING_EMAIL_HINT_KEY, res.email || email); } catch { /* ignore */ }
        setPendingAuth({
          purpose: "REGISTER",
          userId: res.userId,
          email: res.email
        });
        navigateTo("pages/auth/otp-verification.html");
      } catch (err) {
        alertEl.textContent = err.message;
        alertEl.classList.remove("hidden");
      }
    });
  });
}

function initOtp() {
  const pending = getPendingAuth();
  if (!pending) {
    navigateTo("pages/auth/login.html");
    return;
  }

  document.getElementById("otp-purpose-badge").textContent = formatOtpPurpose(pending.purpose);
  document.getElementById("otp-target-email").textContent = pending.email || "your registered email";
  const otpInput = document.getElementById("otp-code-input");
  const submitBtn = document.getElementById("otp-submit-btn");
  const resendBtn = document.getElementById("otp-resend-btn");

  otpInput.value = "";
  otpInput.focus();
  otpInput.addEventListener("input", () => {
    otpInput.value = otpInput.value.replace(/\D/g, "").slice(0, 6);
  });

  let secondsLeft = 300;
  const timerEl = document.getElementById("otp-timer");
  const interval = setInterval(() => {
    secondsLeft = Math.max(0, secondsLeft - 1);
    const m = String(Math.floor(secondsLeft / 60)).padStart(2, "0");
    const s = String(secondsLeft % 60).padStart(2, "0");
    if (timerEl) timerEl.textContent = `${m}:${s}`;
    if (secondsLeft === 0) clearInterval(interval);
  }, 1000);

  let resendCooldown = 0;
  let resendTimer = null;
  function startResendCooldown(sec) {
    if (!resendBtn) return;
    if (resendTimer) clearInterval(resendTimer);
    resendCooldown = sec;
    resendBtn.disabled = true;
    resendBtn.textContent = `Resend Code (${resendCooldown}s)`;
    resendTimer = setInterval(() => {
      resendCooldown = Math.max(0, resendCooldown - 1);
      if (resendCooldown <= 0) {
        clearInterval(resendTimer);
        resendBtn.disabled = false;
        resendBtn.textContent = "Resend Verification Code";
      } else {
        resendBtn.textContent = `Resend Code (${resendCooldown}s)`;
      }
    }, 1000);
  }

  const alertEl = document.getElementById("otp-alert");
  document.getElementById("otp-form")?.addEventListener("submit", async e => {
    e.preventDefault();
    alertEl.classList.add("hidden");
    const code = otpInput.value.trim();
    if (!/^\d{6}$/.test(code)) {
      alertEl.textContent = "Enter a valid 6-digit numeric verification code.";
      alertEl.classList.remove("hidden");
      return;
    }

    await withSubmitting(submitBtn, "Verifying code...", async () => {
      try {
        if (pending.purpose === "REGISTER") {
          await api.verifyRegisterOtp(pending.userId, code);
          clearPendingAuth();
          clearInterval(interval);
          document.getElementById("otp-form")?.classList.add("hidden");
          document.getElementById("otp-info-banner")?.classList.add("hidden");
          document.getElementById("otp-pending-approval-box")?.classList.remove("hidden");
          showToast("Email verified! Awaiting Super User approval.", "success");
        } else {
          const session = await api.verifyLoginOtp(pending.userId, code, pending.deviceName || detectDeviceLabel());
          clearPendingAuth();
          if (session.mustChangePassword) {
            if (session.user?.isSystemAccount) {
              navigateTo("pages/auth/superuser-login.html", { rotate: "1" });
            } else {
              navigateTo("pages/auth/login.html", { rotate: "1" });
            }
            return;
          }
          navigateTo(session.dashboardRoute || getRoleDashboardPath(session.user.roleId));
        }
      } catch (err) {
        alertEl.textContent = err.message;
        alertEl.classList.remove("hidden");
      }
    });
  });

  resendBtn?.addEventListener("click", async () => {
    alertEl.classList.add("hidden");
    let resent = false;
    await withSubmitting(resendBtn, "Sending new code...", async () => {
      try {
        await api.sendOtp(pending.purpose, pending.userId, pending.otpChallengeToken || null);
        otpInput.value = "";
        otpInput.focus();
        showToast("A new 6-digit OTP has been sent to your email.", "info");
        resent = true;
      } catch (err) {
        showToast(err.message, "warn");
      }
    });
    if (resent) startResendCooldown(60);
  });
}

function initReset() {
  const reqForm = document.getElementById("reset-request-form");
  const confForm = document.getElementById("reset-confirm-form");
  const alertEl = document.getElementById("reset-alert");
  const successEl = document.getElementById("reset-success");
  const reqBtn = document.getElementById("reset-req-btn");
  const confBtn = document.getElementById("reset-confirm-btn");
  const stepPill1 = document.getElementById("reset-step-pill-1");
  const stepPill2 = document.getElementById("reset-step-pill-2");
  let targetEmail = "";

  bindPasswordStrength("reset-new-pw", "reset-pw-fill", "reset-pw-label");

  const resetOtpInput = document.getElementById("reset-otp");
  resetOtpInput?.addEventListener("input", () => {
    resetOtpInput.value = resetOtpInput.value.replace(/\D/g, "").slice(0, 6);
  });

  reqForm?.addEventListener("submit", async e => {
    e.preventDefault();
    alertEl.classList.add("hidden");
    successEl.classList.add("hidden");
    targetEmail = document.getElementById("reset-email").value.trim();
    if (!targetEmail) {
      alertEl.textContent = "Please enter your email address.";
      alertEl.classList.remove("hidden");
      return;
    }

    await withSubmitting(reqBtn, "Sending recovery code...", async () => {
      try {
        const res = await api.requestPasswordReset(targetEmail);
        if (resetOtpInput) resetOtpInput.value = "";
        reqForm.classList.add("hidden");
        confForm.classList.remove("hidden");
        stepPill1?.classList.remove("active");
        stepPill1?.classList.add("done");
        stepPill2?.classList.add("active");
        successEl.textContent = res.message || "If an eligible account exists, a reset OTP has been sent to your email.";
        successEl.classList.remove("hidden");
      } catch (err) {
        alertEl.textContent = err.message;
        alertEl.classList.remove("hidden");
      }
    });
  });

  document.getElementById("reset-step-back")?.addEventListener("click", () => {
    confForm.classList.add("hidden");
    reqForm.classList.remove("hidden");
    stepPill1?.classList.remove("done");
    stepPill1?.classList.add("active");
    stepPill2?.classList.remove("active");
    successEl.classList.add("hidden");
    alertEl.classList.add("hidden");
  });

  confForm?.addEventListener("submit", async e => {
    e.preventDefault();
    alertEl.classList.add("hidden");
    const otp = document.getElementById("reset-otp").value.trim();
    const pw = document.getElementById("reset-new-pw").value;
    const confirm = document.getElementById("reset-confirm-pw").value;

    if (!/^\d{6}$/.test(otp)) {
      alertEl.textContent = "Enter the 6-digit numeric recovery OTP.";
      alertEl.classList.remove("hidden");
      return;
    }
    if (pw.length < 8) {
      alertEl.textContent = "New password must be at least 8 characters long.";
      alertEl.classList.remove("hidden");
      return;
    }
    if (pw !== confirm) {
      alertEl.textContent = "Passwords do not match.";
      alertEl.classList.remove("hidden");
      return;
    }

    await withSubmitting(confBtn, "Updating password...", async () => {
      try {
        await api.confirmPasswordReset(targetEmail, otp, pw);
        showToast("Password reset complete! Please sign in.", "success");
        navigateTo("pages/auth/login.html");
      } catch (err) {
        alertEl.textContent = err.message;
        alertEl.classList.remove("hidden");
      }
    });
  });
}

function initSharedAccess() {
  const tokenInput = document.getElementById("share-token-input");
  const alertEl = document.getElementById("shared-alert");
  const fileCard = document.getElementById("shared-file-card");
  const inviteCard = document.getElementById("guest-accept-card");

  const initialToken = getQueryParam("token") || "";
  tokenInput.value = initialToken;

  async function inspect(consume = false) {
    alertEl.classList.add("hidden");
    fileCard.classList.add("hidden");
    inviteCard.classList.add("hidden");
    const tok = tokenInput.value.trim();
    if (!tok) return;

    try {
      const { link, file, pendingInvitation } = await api.accessSharedFile(tok, consume);
      document.getElementById("shared-file-name").textContent = file.fileName;
      document.getElementById("shared-file-size").textContent = formatBytes(file.sizeBytes);
      document.getElementById("shared-views").textContent = `${link.viewsUsed} / ${link.maxViews}`;
      document.getElementById("shared-expires").textContent = formatUtc(link.expiresAt);
      document.getElementById("shared-hash").textContent = file.fileHashHex;
      fileCard.classList.remove("hidden");

      if (consume) {
        showToast(`Download Verified (SHA-256 match): ${file.fileName}`, "success");
      }

      if (pendingInvitation) {
        document.getElementById("invite-guest-email").textContent = pendingInvitation.guestEmail;
        inviteCard.classList.remove("hidden");
      }
    } catch (err) {
      alertEl.textContent = `${err.errorCode || "ERROR"}: ${err.message}`;
      alertEl.classList.remove("hidden");
    }
  }

  document.getElementById("load-token-btn")?.addEventListener("click", () => inspect(false));
  document.getElementById("shared-download-btn")?.addEventListener("click", () => inspect(true));

  document.getElementById("guest-accept-form")?.addEventListener("submit", async e => {
    e.preventDefault();
    const fullName = document.getElementById("guest-fullname").value.trim();
    const pw = document.getElementById("guest-password").value;
    try {
      await api.acceptGuestInvitation(tokenInput.value.trim(), fullName, pw);
      showToast("Guest invitation accepted! Opening Guest Portal.", "success");
      navigateTo("pages/dashboards/guest-dashboard.html");
    } catch (err) {
      alertEl.textContent = err.message;
      alertEl.classList.remove("hidden");
    }
  });

  if (initialToken) inspect(false);
}
