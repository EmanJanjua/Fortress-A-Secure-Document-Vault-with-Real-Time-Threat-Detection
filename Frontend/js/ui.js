// Shared UI Components, Formatters, Modals, Step-Up OTP Prompt & Toasts
export const ICONS = {
  shield: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>`,
  home: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 9l9-7 9 7v11a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/><polyline points="9 22 9 12 15 12 15 22"/></svg>`,
  users: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/></svg>`,
  key: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4"/></svg>`,
  vault: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="16" rx="2"/><circle cx="12" cy="12" r="3"/><path d="M12 9v-2M12 17v-2M9 12H7M17 12h-2"/></svg>`,
  file: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg>`,
  share: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="18" cy="5" r="3"/><circle cx="6" cy="12" r="3"/><circle cx="18" cy="19" r="3"/><line x1="8.59" y1="13.51" x2="15.42" y2="17.49"/><line x1="15.41" y1="6.51" x2="8.59" y2="10.49"/></svg>`,
  mail: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 4h16c1.1 0 2 .9 2 2v12c0 1.1-.9 2-2 2H4c-1.1 0-2-.9-2-2V6c0-1.1.9-2 2-2z"/><polyline points="22,6 12,13 2,6"/></svg>`,
  alert: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>`,
  sliders: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="4" y1="21" x2="4" y2="14"/><line x1="4" y1="10" x2="4" y2="3"/><line x1="12" y1="21" x2="12" y2="12"/><line x1="12" y1="8" x2="12" y2="3"/><line x1="20" y1="21" x2="20" y2="16"/><line x1="20" y1="12" x2="20" y2="3"/></svg>`,
  list: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="8" y1="6" x2="21" y2="6"/><line x1="8" y1="12" x2="21" y2="12"/><line x1="8" y1="18" x2="21" y2="18"/><line x1="3" y1="6" x2="3.01" y2="6"/><line x1="3" y1="12" x2="3.01" y2="12"/><line x1="3" y1="18" x2="3.01" y2="18"/></svg>`,
  check: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg>`,
  bell: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9"/><path d="M13.73 21a2 2 0 0 1-3.46 0"/></svg>`,
  settings: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>`,
  back: `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><line x1="19" y1="12" x2="5" y2="12"/><polyline points="12 19 5 12 12 5"/></svg>`,
  eye: `<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>`,
  logout: `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" y1="12" x2="9" y2="12"/></svg>`,
  close: `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>`
};

export function esc(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

// Canonical backend "TopSecret" -> Human-readable UI "Top Secret"
export function formatClassification(value) {
  if (!value) return "Normal";
  if (value === "TopSecret" || value === "Top Secret") return "Top Secret";
  return value;
}

export function classificationBadge(value) {
  const label = formatClassification(value);
  if (value === "TopSecret" || label === "Top Secret") {
    return `<span class="badge badge-danger">${esc(label)}</span>`;
  }
  if (value === "Confidential") {
    return `<span class="badge badge-warn">${esc(label)}</span>`;
  }
  return `<span class="badge badge-info">${esc(label)}</span>`;
}

export function statusBadge(status) {
  switch (status) {
    case "Active":
    case "Allowed":
    case "Sent":
    case "Accepted":
      return `<span class="badge badge-success">${esc(status)}</span>`;
    case "ApprovedPendingPassword":
      return `<span class="badge badge-info">Approved (Set Password)</span>`;
    case "PendingVerification":
    case "PendingApproval":
    case "Pending":
    case "Suspicious":
      return `<span class="badge badge-warn">${esc(status)}</span>`;
    case "Locked":
    case "Rejected":
    case "Denied":
    case "Failed":
    case "Revoked":
    case "Deleted":
    case "Quarantined":
    case "Expired":
    case "Disabled":
    case "Critical":
      return `<span class="badge badge-danger">${esc(status)}</span>`;
    default:
      return `<span class="badge badge-neutral">${esc(status)}</span>`;
  }
}

export function getThreatLevelMeta(score) {
  const s = Number(score || 0);
  if (s >= 70) return { label: "Critical", cls: "badge-danger", color: "#B42318" };
  if (s >= 40) return { label: "Suspicious", cls: "badge-warn", color: "#9A5506" };
  if (s >= 12) return { label: "Early Warning", cls: "badge-warn", color: "#B76E14" };
  return { label: "Normal", cls: "badge-success", color: "#1F7A4C" };
}

export function formatBytes(bytes) {
  const b = Number(bytes || 0);
  if (b < 1024) return `${b} B`;
  if (b < 1024 * 1024) return `${(b / 1024).toFixed(1)} KB`;
  return `${(b / (1024 * 1024)).toFixed(2)} MB`;
}

function parseUtcDate(iso) {
  if (!iso) return null;
  if (iso instanceof Date) return iso;
  let str = String(iso).trim();
  // Database DATETIME2 columns store UTC (SYSUTCDATETIME); normalize missing 'Z' so JS never misreads UTC as local time.
  if (/^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}/.test(str) && !/(Z|[+-]\d{2}:?\d{2})$/i.test(str)) {
    str = str.replace(" ", "T") + "Z";
  }
  const d = new Date(str);
  return Number.isNaN(d.getTime()) ? null : d;
}

export function formatPkt(iso) {
  const d = parseUtcDate(iso);
  if (!d) return iso ? String(iso) : "—";
  const parts = new Intl.DateTimeFormat("en-US", {
    timeZone: "Asia/Karachi",
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    hour12: true
  }).formatToParts(d);
  const get = type => parts.find(p => p.type === type)?.value || "";
  return `${get("year")}-${get("month")}-${get("day")} ${get("hour")}:${get("minute")} ${get("dayPeriod").toUpperCase()} PKT`;
}

export function formatUtc(iso) {
  return formatPkt(iso);
}

export function showToast(message, type = "info") {
  let container = document.getElementById("fortress-toast-container");
  if (!container) {
    container = document.createElement("div");
    container.id = "fortress-toast-container";
    container.className = "toast-container";
    document.body.appendChild(container);
  }
  const toast = document.createElement("div");
  toast.className = `toast toast-${type}`;
  toast.textContent = message;
  container.appendChild(toast);
  setTimeout(() => {
    toast.remove();
  }, 4200);
}

export function bindPasswordToggles(root = document) {
  root.querySelectorAll("[data-toggle-password]").forEach(btn => {
    if (btn.dataset.bound) return;
    btn.dataset.bound = "1";
    btn.innerHTML = ICONS.eye;
    btn.addEventListener("click", () => {
      const targetId = btn.getAttribute("data-toggle-password");
      const input = document.getElementById(targetId);
      if (!input) return;
      input.type = input.type === "password" ? "text" : "password";
    });
  });
}

export function openModal({ title, bodyHtml, footerHtml = "", maxWidth = "500px", onMount = null }) {
  closeModal();
  const backdrop = document.createElement("div");
  backdrop.id = "fortress-modal-backdrop";
  backdrop.className = "modal-backdrop";
  backdrop.innerHTML = `
    <div class="modal-window" style="max-width:${maxWidth}" role="dialog" aria-modal="true">
      <div class="modal-header">
        <h3 class="modal-title">${esc(title)}</h3>
        <button type="button" class="btn-icon" id="fortress-modal-close" aria-label="Close modal">${ICONS.close}</button>
      </div>
      <div class="modal-body">${bodyHtml}</div>
      ${footerHtml ? `<div class="modal-footer">${footerHtml}</div>` : ""}
    </div>
  `;
  document.body.appendChild(backdrop);

  const closeBtn = document.getElementById("fortress-modal-close");
  closeBtn?.addEventListener("click", closeModal);
  backdrop.addEventListener("click", e => {
    if (e.target === backdrop) closeModal();
  });

  if (typeof onMount === "function") onMount(backdrop);
  return backdrop;
}

export function closeModal() {
  document.getElementById("fortress-modal-backdrop")?.remove();
}

export function confirmDialog({ title, message, confirmLabel = "Confirm", onConfirm }) {
  openModal({
    title,
    bodyHtml: `<p style="line-height:1.55;">${esc(message)}</p>`,
    footerHtml: `
      <button type="button" class="btn-link-cancel" id="confirm-cancel-btn">Cancel</button>
      <button type="button" class="btn btn-primary" id="confirm-ok-btn">${esc(confirmLabel)}</button>
    `,
    onMount: () => {
      document.getElementById("confirm-cancel-btn")?.addEventListener("click", closeModal);
      document.getElementById("confirm-ok-btn")?.addEventListener("click", async () => {
        await onConfirm();
        closeModal();
      });
    }
  });
}

// Reusable Global Step-Up OTP Dialog (SENSITIVE_ACTION)
export function promptStepUpOtpModal(reasonText, apiSendOtpFn) {
  return new Promise((resolve, reject) => {
    openModal({
      title: "Step-Up 2FA Verification Required",
      bodyHtml: `
        <div class="alert alert-warn" style="margin-bottom:12px;">
          <div>
            <strong>Security Check:</strong> ${esc(reasonText)}<br>
            <span class="form-hint">A 6-digit verification code has been sent to your registered email inbox.</span>
          </div>
        </div>
        <div class="form-group">
          <label class="form-label" for="stepup-otp-input">6-Digit Verification Code</label>
          <input id="stepup-otp-input" class="form-control mono" maxlength="6" placeholder="Enter 6-digit code" value="" />
          <span class="form-error hidden" id="stepup-otp-err"></span>
        </div>
      `,
      footerHtml: `
        <button type="button" class="btn btn-secondary btn-sm" id="stepup-resend-btn">Resend OTP</button>
        <button type="button" class="btn-link-cancel" id="stepup-cancel-btn">Cancel</button>
        <button type="button" class="btn btn-primary" id="stepup-verify-btn">Verify &amp; Continue</button>
      `,
      onMount: async () => {
        try {
          if (apiSendOtpFn) {
            await apiSendOtpFn();
          }
        } catch (err) {
          showToast(err.message, "warn");
        }

        document.getElementById("stepup-resend-btn")?.addEventListener("click", async () => {
          try {
            if (apiSendOtpFn) {
              await apiSendOtpFn();
            }
            const inp = document.getElementById("stepup-otp-input");
            if (inp) inp.value = "";
            showToast("New Step-Up OTP sent to your email.", "info");
          } catch (err) {
            showToast(err.message, "warn");
          }
        });

        document.getElementById("stepup-cancel-btn")?.addEventListener("click", () => {
          closeModal();
          reject(new Error("Step-up verification cancelled."));
        });

        document.getElementById("stepup-verify-btn")?.addEventListener("click", () => {
          const val = (document.getElementById("stepup-otp-input")?.value || "").trim();
          const errEl = document.getElementById("stepup-otp-err");
          if (!/^\d{6}$/.test(val)) {
            errEl.textContent = "Please enter a valid 6-digit numeric OTP code.";
            errEl.classList.remove("hidden");
            return;
          }
          closeModal();
          resolve(val);
        });
      }
    });
  });
}
