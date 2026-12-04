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

  document.querySelectorAll("[data-demo-role]").forEach(btn => {
    btn.addEventListener("click", async () => {
      const roleId = Number(btn.getAttribute("data-demo-role"));
      try {
        await api.demoQuickSwitchRole(roleId);
        navigateTo(getRoleDashboardPath(roleId));
      } catch (err) {
        showToast(err.message, "danger");
      }
    });
  });

  document.getElementById("reset-demo-btn")?.addEventListener("click", async () => {
    await api.resetDemoData();
    showToast("Prototype demo database reset to initial state.", "success");
    window.location.reload();
  });
}

function initLogin() {
  const preset = document.getElementById("login-demo-preset");
  const emailInput = document.getElementById("login-email");
  const pwInput = document.getElementById("login-password");
  const alertEl = document.getElementById("login-alert");

  preset?.addEventListener("change", () => {
    if (!preset.value) return;
    const [em, pw] = preset.value.split("|");
    emailInput.value = em;
    pwInput.value = pw;
  });

  document.getElementById("login-form")?.addEventListener("submit", async e => {
    e.preventDefault();
    alertEl.classList.add("hidden");
    const email = emailInput.value.trim();
    const password = pwInput.value;
    const device = document.getElementById("login-device")?.value.trim() || "DesktopBrowser";

    if (!email || !password) {
      alertEl.textContent = "Please enter both email and password.";
      alertEl.classList.remove("hidden");
      return;
    }

    try {
      const res = await api.login(email, password, device);
      setPendingAuth({
        purpose: "LOGIN",
        userId: res.userId,
        email: res.email,
        deviceName: device,
        demoOtp: res.demoOtp
      });
      navigateTo("pages/auth/otp-verification.html");
    } catch (err) {
      alertEl.textContent = err.message;
      alertEl.classList.remove("hidden");
    }
  });
}

function initRegister() {
  const alertEl = document.getElementById("reg-alert");
  document.getElementById("register-form")?.addEventListener("submit", async e => {
    e.preventDefault();
    alertEl.classList.add("hidden");
    const fullName = document.getElementById("reg-fullname").value.trim();
    const email = document.getElementById("reg-email").value.trim();
    const password = document.getElementById("reg-password").value;
    const confirm = document.getElementById("reg-confirm").value;

    if (!fullName || !email || password.length < 8) {
      alertEl.textContent = "Full name, valid email, and password (at least 8 characters) are required.";
      alertEl.classList.remove("hidden");
      return;
    }
    if (password !== confirm) {
      alertEl.textContent = "Passwords do not match.";
      alertEl.classList.remove("hidden");
      return;
    }

    try {
      const res = await api.register(fullName, email, password);
      setPendingAuth({
        purpose: "REGISTER",
        userId: res.userId,
        email: res.email,
        demoOtp: res.demoOtp
      });
      navigateTo("pages/auth/otp-verification.html");
    } catch (err) {
      alertEl.textContent = err.message;
      alertEl.classList.remove("hidden");
    }
  });
}

function initOtp() {
  const pending = getPendingAuth();
  if (!pending) {
    navigateTo("pages/auth/login.html");
    return;
  }

  document.getElementById("otp-purpose-badge").textContent = pending.purpose;
  document.getElementById("otp-target-email").textContent = pending.email || "user@fortress.local";
  document.getElementById("otp-demo-code").textContent = pending.demoOtp || "739201";
  const otpInput = document.getElementById("otp-code-input");
  otpInput.value = pending.demoOtp || "";

  let secondsLeft = 300;
  const timerEl = document.getElementById("otp-timer");
  const interval = setInterval(() => {
    secondsLeft = Math.max(0, secondsLeft - 1);
    const m = String(Math.floor(secondsLeft / 60)).padStart(2, "0");
    const s = String(secondsLeft % 60).padStart(2, "0");
    if (timerEl) timerEl.textContent = `${m}:${s}`;
    if (secondsLeft === 0) clearInterval(interval);
  }, 1000);

  const alertEl = document.getElementById("otp-alert");
  document.getElementById("otp-form")?.addEventListener("submit", async e => {
    e.preventDefault();
    alertEl.classList.add("hidden");
    const code = otpInput.value.trim();
    if (!/^\d{6}$/.test(code)) {
      alertEl.textContent = "Enter a valid 6-digit OTP code.";
      alertEl.classList.remove("hidden");
      return;
    }

    try {
      if (pending.purpose === "REGISTER") {
        await api.verifyRegisterOtp(pending.userId, code);
        clearPendingAuth();
        showToast("Account activated! Please sign in.", "success");
        navigateTo("pages/auth/login.html");
      } else {
        const session = await api.verifyLoginOtp(pending.userId, code, pending.deviceName || "DesktopBrowser");
        clearPendingAuth();
        navigateTo(getRoleDashboardPath(session.user.roleId));
      }
    } catch (err) {
      alertEl.textContent = err.message;
      alertEl.classList.remove("hidden");
    }
  });

  document.getElementById("otp-resend-btn")?.addEventListener("click", async () => {
    try {
      const res = await api.sendOtp(pending.purpose, pending.userId);
      document.getElementById("otp-demo-code").textContent = res.demoOtp;
      otpInput.value = res.demoOtp;
      showToast("OTP resent (Prototype Demo).", "info");
    } catch (err) {
      showToast(err.message, "warn");
    }
  });
}

function initReset() {
  const reqForm = document.getElementById("reset-request-form");
  const confForm = document.getElementById("reset-confirm-form");
  const alertEl = document.getElementById("reset-alert");
  const successEl = document.getElementById("reset-success");
  let targetEmail = "";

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
    try {
      const res = await api.requestPasswordReset(targetEmail);
      document.getElementById("reset-demo-code").textContent = res.demoOtp;
      document.getElementById("reset-otp").value = res.demoOtp;
      reqForm.classList.add("hidden");
      confForm.classList.remove("hidden");
      successEl.textContent = res.message;
      successEl.classList.remove("hidden");
    } catch (err) {
      alertEl.textContent = err.message;
      alertEl.classList.remove("hidden");
    }
  });

  document.getElementById("reset-step-back")?.addEventListener("click", () => {
    confForm.classList.add("hidden");
    reqForm.classList.remove("hidden");
  });

  confForm?.addEventListener("submit", async e => {
    e.preventDefault();
    alertEl.classList.add("hidden");
    const otp = document.getElementById("reset-otp").value.trim();
    const pw = document.getElementById("reset-new-pw").value;
    const confirm = document.getElementById("reset-confirm-pw").value;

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

    try {
      await api.confirmPasswordReset(targetEmail, otp, pw);
      showToast("Password reset complete! Please sign in.", "success");
      navigateTo("pages/auth/login.html");
    } catch (err) {
      alertEl.textContent = err.message;
      alertEl.classList.remove("hidden");
    }
  });
}

function initSharedAccess() {
  const tokenInput = document.getElementById("share-token-input");
  const alertEl = document.getElementById("shared-alert");
  const fileCard = document.getElementById("shared-file-card");
  const inviteCard = document.getElementById("guest-accept-card");

  const initialToken = getQueryParam("token") || "demo-guest-token-9f8e7d6c5b4a3210";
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
        showToast(`Prototype Download Verified (SHA-256 match): ${file.fileName}`, "success");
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

  inspect(false);
}
