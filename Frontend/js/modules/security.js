import { initProtectedPage } from "../app.js";
import { api } from "../api.js";
import { hasPermission } from "../auth.js";
import { navigateTo } from "../router.js";
import {
  esc,
  statusBadge,
  getThreatLevelMeta,
  formatUtc,
  showToast
} from "../ui.js";
import { openLockModal, openUnlockModal } from "./users.js";

const page = document.body.dataset.securityPage;

document.addEventListener("DOMContentLoaded", () => {
  if (page === "dashboard") {
    initProtectedPage({
      title: "Threat Monitoring Dashboard",
      subtitle: "Cumulative threat scoring, early-warning indicators & automated account locking",
      activeMenuKey: "threats",
      allowedRoles: [1, 2, 6],
      onReady: user => renderThreatDashboard(user)
    });
  } else if (page === "events") {
    initProtectedPage({
      title: "Threat Events Log",
      subtitle: "Real-time security violation telemetry across ThreatRules",
      activeMenuKey: "events",
      allowedRoles: [1, 2, 6],
      onReady: () => renderThreatEvents()
    });
  } else if (page === "rules") {
    initProtectedPage({
      title: "Threat Rules & Thresholds",
      subtitle: "Configure point weights and review escalation thresholds",
      activeMenuKey: "rules",
      allowedRoles: [1, 2, 6],
      onReady: user => renderThreatRules(user)
    });
  }
});

async function renderThreatDashboard(actor) {
  const root = document.getElementById("security-root");
  let data = await api.getThreatOverview();
  let tab = "all"; // all | locked
  const canLock = hasPermission(actor, "USER_LOCK");
  const canUnlock = hasPermission(actor, "USER_UNLOCK");

  function draw() {
    const monitored = data.users.filter(u => tab === "all" || u.status === "Locked");
    const lockedCount = data.users.filter(u => u.status === "Locked").length;
    const suspCount = data.users.filter(u => u.threatScore >= 40 && u.threatScore < 70).length;
    const earlyCount = data.users.filter(u => u.threatScore >= 12 && u.threatScore < 40).length;

    root.innerHTML = `
      <div class="alert alert-info">
        <div>
          <strong>Threshold Policy:</strong>
          <span class="badge badge-warn">12+ Early Warning (Proposed)</span>
          <span class="badge badge-warn">40+ Suspicious (Backend Seeded)</span>
          <span class="badge badge-danger">70+ Critical Auto-Lock (Backend Enforced)</span>
        </div>
      </div>

      <div class="grid-4" style="margin-bottom:18px;">
        <div class="kpi-card"><span class="kpi-label">Locked Accounts</span><span class="kpi-value">${lockedCount}</span><span class="kpi-meta">Sessions revoked</span></div>
        <div class="kpi-card"><span class="kpi-label">Suspicious (40&ndash;69)</span><span class="kpi-value">${suspCount}</span><span class="kpi-meta">Step-up alert</span></div>
        <div class="kpi-card"><span class="kpi-label">Early Warning (12&ndash;39)</span><span class="kpi-value">${earlyCount}</span><span class="kpi-meta">Proposed threshold</span></div>
        <div class="kpi-card"><span class="kpi-label">Total Threat Events</span><span class="kpi-value">${data.events.length}</span><span class="kpi-meta">Across all rules</span></div>
      </div>

      <div class="page-toolbar">
        <div class="tabs" style="margin-bottom:0;">
          <button type="button" class="tab-btn ${tab==="all"?"active":""}" data-tab="all">All Monitored Accounts (${data.users.length})</button>
          <button type="button" class="tab-btn ${tab==="locked"?"active":""}" data-tab="locked">Locked Accounts (${lockedCount})</button>
        </div>
        ${canLock ? `<button type="button" class="btn btn-primary" id="btn-sim-attack">Simulate Attack on Member (Demo)</button>` : ""}
      </div>

      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>User</th>
              <th>Role</th>
              <th>Threat Score</th>
              <th>Threat Level</th>
              <th>Status</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            ${monitored.length === 0 ? `<tr><td colspan="6" style="text-align:center; padding:26px;">No accounts in this view.</td></tr>` : monitored.map(u => {
              const tm = getThreatLevelMeta(u.threatScore);
              return `
                <tr>
                  <td><strong>${esc(u.fullName)}</strong><div class="form-hint">${esc(u.email)}</div></td>
                  <td><span class="badge badge-info">${esc(u.roleName)}</span></td>
                  <td style="width:190px;">
                    <strong>${u.threatScore} / 100</strong>
                    <div class="threat-meter-bar" style="height:7px; margin:4px 0 0;">
                      <div class="threat-meter-fill" style="width:${u.threatScore}%; background:${tm.color};"></div>
                    </div>
                  </td>
                  <td><span class="badge ${tm.cls}">${esc(tm.label)}</span></td>
                  <td>${statusBadge(u.status)}</td>
                  <td>
                    <div class="table-actions">
                      ${actor.roleId !== 6 ? `<button type="button" class="btn btn-ghost btn-sm" data-sec-details="${u.userId}">Security Details</button>` : ""}
                      ${!u.isSystemAccount && u.status !== "Locked" && canLock ? `<button type="button" class="btn btn-secondary btn-sm" data-sec-lock="${u.userId}">Lock</button>` : ""}
                      ${!u.isSystemAccount && u.status === "Locked" && canUnlock ? `<button type="button" class="btn btn-primary btn-sm" data-sec-unlock="${u.userId}">Unlock</button>` : ""}
                    </div>
                  </td>
                </tr>
              `;
            }).join("")}
          </tbody>
        </table>
      </div>
    `;

    root.querySelectorAll("[data-tab]").forEach(b => b.addEventListener("click", () => { tab = b.dataset.tab; draw(); }));
    root.querySelectorAll("[data-sec-details]").forEach(b => b.addEventListener("click", () => navigateTo("pages/users/user-details.html", { userId: b.dataset.secDetails })));
    root.querySelectorAll("[data-sec-lock]").forEach(b => b.addEventListener("click", () => {
      const target = data.users.find(x => x.userId === Number(b.dataset.secLock));
      openLockModal(target, async () => { data = await api.getThreatOverview(); draw(); });
    }));
    root.querySelectorAll("[data-sec-unlock]").forEach(b => b.addEventListener("click", () => {
      const target = data.users.find(x => x.userId === Number(b.dataset.secUnlock));
      openUnlockModal(target, async () => { data = await api.getThreatOverview(); draw(); });
    }));

    document.getElementById("btn-sim-attack")?.addEventListener("click", async () => {
      const target = data.users.find(u => !u.isSystemAccount && u.status === "Active" && u.roleId === 4)
        || data.users.find(u => !u.isSystemAccount && u.status === "Active");
      if (!target) {
        showToast("No unlocked non-system target user available for demo attack.", "warn");
        return;
      }
      await api.simulateAttackDemo(target.userId);
      data = await api.getThreatOverview();
      draw();
      showToast(`Demo Attack: ${target.email} crossed 70 pts and was auto-locked!`, "danger");
    });
  }

  draw();
}

async function renderThreatEvents() {
  const root = document.getElementById("security-root");
  const data = await api.getThreatOverview();
  let search = "";
  let typeFilter = "";

  function draw() {
    const filtered = data.events.filter(e => {
      const q = search.toLowerCase();
      return (!q || e.userEmail.toLowerCase().includes(q) || (e.description || "").toLowerCase().includes(q)) &&
        (!typeFilter || e.eventType === typeFilter);
    });

    root.innerHTML = `
      <div class="page-toolbar">
        <div class="toolbar-filters">
          <input id="te-search" class="form-control" style="width:240px;" placeholder="Search email or description..." value="${esc(search)}" />
          <select id="te-type" class="form-select" style="width:210px;">
            <option value="">All Event Types</option>
            ${data.rules.map(r => `<option value="${esc(r.eventType)}" ${typeFilter===r.eventType?"selected":""}>${esc(r.eventType)}</option>`).join("")}
          </select>
        </div>
      </div>

      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>Event ID</th>
              <th>User</th>
              <th>Event Type</th>
              <th>Points Added</th>
              <th>Description</th>
              <th>Timestamp</th>
            </tr>
          </thead>
          <tbody>
            ${filtered.length === 0 ? `<tr><td colspan="6" style="text-align:center; padding:26px;">No threat events match filters.</td></tr>` : filtered.map(e => `
              <tr>
                <td class="mono">#${e.eventId}</td>
                <td>${esc(e.userEmail)}</td>
                <td><span class="badge badge-warn mono">${esc(e.eventType)}</span></td>
                <td><strong>+${e.points}</strong></td>
                <td>${esc(e.description || "")}</td>
                <td class="text-muted">${formatUtc(e.createdAt)}</td>
              </tr>
            `).join("")}
          </tbody>
        </table>
      </div>
    `;

    document.getElementById("te-search")?.addEventListener("input", e => { search = e.target.value; draw(); });
    document.getElementById("te-type")?.addEventListener("change", e => { typeFilter = e.target.value; draw(); });
  }

  draw();
}

async function renderThreatRules(actor) {
  const root = document.getElementById("security-root");
  const data = await api.getThreatOverview();
  const canEdit = hasPermission(actor, "USER_MANAGE");

  root.innerHTML = `
    ${!canEdit ? `<div class="alert alert-info"><span><strong>Read-Only View:</strong> Only Super User can modify ThreatRule point weights.</span></div>` : ""}
    <div class="table-wrap">
      <table class="data-table">
        <thead>
          <tr>
            <th>Event Type</th>
            <th>Description</th>
            <th>Points (0&ndash;100)</th>
            <th>Enabled</th>
            <th>Last Updated</th>
            ${canEdit ? `<th>Action</th>` : ""}
          </tr>
        </thead>
        <tbody>
          ${data.rules.map(r => `
            <tr>
              <td class="mono"><strong>${esc(r.eventType)}</strong></td>
              <td>${esc(r.description || "")}</td>
              <td>
                <input type="number" min="0" max="100" class="form-control" style="width:90px;" id="pts-${esc(r.eventType)}" value="${r.points}" ${canEdit ? "" : "disabled"} />
              </td>
              <td>
                <label class="toggle-switch">
                  <input type="checkbox" id="enb-${esc(r.eventType)}" ${r.isEnabled ? "checked" : ""} ${canEdit ? "" : "disabled"} />
                  <span class="toggle-slider"></span>
                </label>
              </td>
              <td class="text-muted">${formatUtc(r.updatedAt)}</td>
              ${canEdit ? `<td><button type="button" class="btn btn-primary btn-sm" data-save-rule="${esc(r.eventType)}">Save</button></td>` : ""}
            </tr>
          `).join("")}
        </tbody>
      </table>
    </div>
  `;

  root.querySelectorAll("[data-save-rule]").forEach(btn => {
    btn.addEventListener("click", async () => {
      const eventType = btn.dataset.saveRule;
      const points = document.getElementById(`pts-${eventType}`).value;
      const isEnabled = document.getElementById(`enb-${eventType}`).checked;
      try {
        await api.updateThreatRule(eventType, { points, isEnabled });
        showToast(`Rule ${eventType} updated (${points} pts).`, "success");
      } catch (err) {
        showToast(err.message, "danger");
      }
    });
  });
}
