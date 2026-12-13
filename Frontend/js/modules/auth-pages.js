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
  formatBytes,
  formatUtc,
  showToast,
  bindPasswordToggles
} from "../ui.js";

const pageType = document.body.dataset.authPage;

document.addEventListener("DOMContentLoaded", () => {
  const backBtn = document.getElementById("auth-back-btn");
  if (backBtn) backBtn.innerHTML = ICONS.back;
  bindPasswordToggles();

  if (pageType === "welcome") initWelcome();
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

function initLogin() {
  const emailInput = document.getElementById("login-email");
  const pwInput = document.getElementById("login-password");
  const deviceInput = document.getElementById("login-device");
  const alertEl = document.getElementById("login-alert");
  const submitBtn = document.getElementById("login-submit-btn");

  if (deviceInput && !deviceInput.value.trim()) {
    deviceInput.value = detectDeviceLabel();
  }

  document.getElementById("login-form")?.addEventListener("submit", async e => {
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
  bindPasswordStrength("reg-password", "reg-pw-fill", "reg-pw-label");

  document.getElementById("register-form")?.addEventListener("submit", async e => {
    e.preventDefault();
    alertEl.classList.add("hidden");
    const fullName = document.getElementById("reg-fullname").value.trim();
    const email = document.getElementById("reg-email").value.trim();
    const password = document.getElementById("reg-password").value;
    const confirm = document.getElementById("reg-confirm").value;

    if (!fullName || !email || password.length < 8) {
      alertEl.textContent = "Full name, valid email address, and password (minimum 8 characters) are required.";
      alertEl.classList.remove("hidden");
      return;
    }
    if (password !== confirm) {
      alertEl.textContent = "Passwords do not match.";
      alertEl.classList.remove("hidden");
      return;
    }

    await withSubmitting(submitBtn, "Creating account & sending OTP...", async () => {
      try {
        const res = await api.register(fullName, email, password);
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
          showToast("Account activated! Please sign in.", "success");
          navigateTo("pages/auth/login.html");
        } else {
          const session = await api.verifyLoginOtp(pending.userId, code, pending.deviceName || detectDeviceLabel());
          clearPendingAuth();
          navigateTo(getRoleDashboardPath(session.user.roleId));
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
