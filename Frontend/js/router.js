// Path & History Router for Multi-Page Prototype
const ROLE_HOME = {
  1: "pages/dashboards/superuser-dashboard.html",
  2: "pages/dashboards/security-admin-dashboard.html",
  3: "pages/dashboards/vault-manager-dashboard.html",
  4: "pages/dashboards/member-dashboard.html",
  5: "pages/dashboards/guest-dashboard.html",
  6: "pages/dashboards/auditor-dashboard.html"
};

export function getRootPrefix() {
  const path = window.location.pathname.replace(/\\/g, "/");
  if (path.includes("/pages/")) {
    return "../../";
  }
  return "./";
}

export function resolveUrl(relFromFrontendRoot) {
  const clean = relFromFrontendRoot.replace(/^\/+/, "");
  return getRootPrefix() + clean;
}

export function getRoleDashboardPath(roleId) {
  return ROLE_HOME[Number(roleId)] || "pages/dashboards/member-dashboard.html";
}

export function navigateTo(relFromFrontendRoot, params = null) {
  let target = resolveUrl(relFromFrontendRoot);
  if (params && Object.keys(params).length > 0) {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== null && v !== undefined && v !== "") qs.set(k, String(v));
    });
    const str = qs.toString();
    if (str) target += (target.includes("?") ? "&" : "?") + str;
  }
  window.location.href = target;
}

export function goBack(fallbackRelPath = null) {
  if (window.history.length > 1 && document.referrer && document.referrer.startsWith(window.location.origin)) {
    window.history.back();
    return;
  }
  if (fallbackRelPath) {
    navigateTo(fallbackRelPath);
  } else {
    navigateTo("index.html");
  }
}

export function getQueryParam(name) {
  return new URLSearchParams(window.location.search).get(name);
}
