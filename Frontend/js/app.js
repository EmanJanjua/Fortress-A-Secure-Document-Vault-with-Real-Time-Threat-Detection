import { requireAuth } from "./auth.js";
import { renderDesktopChrome } from "./navigation.js";
import { getRoleDashboardPath } from "./router.js";
import { showToast, esc } from "./ui.js";

export async function initProtectedPage({
  title,
  subtitle = "",
  activeMenuKey = "",
  backFallback = null,
  allowedRoles = null,
  onReady
}) {
  const user = requireAuth(allowedRoles);
  if (!user) return;

  renderDesktopChrome({
    user,
    title,
    subtitle,
    backFallback: backFallback || getRoleDashboardPath(user.roleId),
    activeMenuKey
  });

  if (typeof onReady === "function") {
    try {
      await onReady(user);
    } catch (err) {
      const msg = err?.message || "An unexpected error occurred.";
      showToast(msg, "danger");
      const content = document.getElementById("page-content");
      if (content) {
        const target = content.querySelector("[id$='-root']") || content;
        target.innerHTML = `
          <div class="frost-panel" style="padding:24px; max-width:640px;">
            <div class="alert alert-danger" style="margin-bottom:14px;">
              <span><strong>Could not load view:</strong> ${esc(msg)}</span>
            </div>
            <button type="button" class="btn btn-primary btn-sm" id="page-retry-btn">Retry</button>
          </div>
        `;
        document.getElementById("page-retry-btn")?.addEventListener("click", () => window.location.reload());
      }
    }
  }
}
