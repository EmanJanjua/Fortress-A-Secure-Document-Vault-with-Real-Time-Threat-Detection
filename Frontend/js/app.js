import { requireAuth } from "./auth.js";
import { renderDesktopChrome } from "./navigation.js";
import { getRoleDashboardPath } from "./router.js";
import { showToast } from "./ui.js";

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
      showToast(err.message || "Unexpected prototype error.", "danger");
    }
  }
}
