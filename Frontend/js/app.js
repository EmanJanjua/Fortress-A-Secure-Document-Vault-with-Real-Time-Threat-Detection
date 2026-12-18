import { requireAuth, setActiveSession, getSessionToken, clearSession } from "./auth.js";
import { api } from "./api.js";
import { renderDesktopChrome } from "./navigation.js";
import { getRoleDashboardPath, navigateTo } from "./router.js";
import { showToast, esc } from "./ui.js";

export async function initProtectedPage({
  title,
  subtitle = "",
  activeMenuKey = "",
  backFallback = null,
  allowedRoles = null,
  onReady
}) {
  let user = requireAuth(allowedRoles);
  if (!user) return;

  try {
    const me = await api.getMe();
    if (me?.user) {
      const token = getSessionToken();
      if (token) setActiveSession(token, me.user.userId, me.user);
      user = { ...me.user };
    }
    if (me?.mustChangePassword) {
      if (user?.isSystemAccount) {
        navigateTo("pages/auth/superuser-login.html", { rotate: "1" });
      } else {
        navigateTo("pages/auth/login.html", { rotate: "1" });
      }
      return;
    }
    if (Array.isArray(allowedRoles) && allowedRoles.length > 0 && !allowedRoles.includes(user.roleId)) {
      navigateTo(me?.dashboardRoute || getRoleDashboardPath(user.roleId));
      return;
    }
  } catch (err) {
    if (err?.errorCode === "MUST_CHANGE_PASSWORD") {
      if (user?.isSystemAccount) {
        navigateTo("pages/auth/superuser-login.html", { rotate: "1" });
      } else {
        navigateTo("pages/auth/login.html", { rotate: "1" });
      }
      return;
    }
    if (err?.status === 401) {
      clearSession();
      navigateTo("pages/auth/login.html");
      return;
    }
  }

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
