// Fortress Prototype Mock Store (Aligned 1-to-1 with 18 SQL Tables & Section D DTOs)
const DB_KEY = "fortress_proto_db_v1";

function hoursAgo(h) {
  return new Date(Date.now() - h * 3600 * 1000).toISOString();
}
function minsAgo(m) {
  return new Date(Date.now() - m * 60 * 1000).toISOString();
}
function minsFromNow(m) {
  return new Date(Date.now() + m * 60 * 1000).toISOString();
}
function hoursFromNow(h) {
  return new Date(Date.now() + h * 3600 * 1000).toISOString();
}

export function deterministicHex(seedText) {
  let h1 = 0x811c9dc5;
  let h2 = 0x9e3779b9;
  for (let i = 0; i < seedText.length; i++) {
    const ch = seedText.charCodeAt(i);
    h1 ^= ch;
    h1 = Math.imul(h1, 0x01000193) >>> 0;
    h2 ^= (ch + i) & 0xff;
    h2 = Math.imul(h2, 0x85ebca6b) >>> 0;
  }
  return (
    h1.toString(16).padStart(8, "0") +
    h2.toString(16).padStart(8, "0") +
    ((h1 ^ h2) >>> 0).toString(16).padStart(8, "0") +
    ((h1 + h2) >>> 0).toString(16).padStart(8, "0")
  ).repeat(2).slice(0, 64).toUpperCase();
}

export function computeCanonicalAuditHash(entry, prevHash) {
  const canonical = [
    entry.timestamp,
    entry.userId ?? "NULL",
    entry.action || "",
    entry.resource || "",
    entry.result || "Allowed",
    entry.ipOrDevice || "",
    entry.isOverride ? "1" : "0",
    prevHash || "0".repeat(64)
  ].join("|");
  return deterministicHex(canonical);
}

function createInitialDb() {
  const roles = [
    { roleId: 1, roleName: "Super User", enumKey: "SuperUser", description: "Complete system owner; undeletable; override powers" },
    { roleId: 2, roleName: "Security Admin", enumKey: "SecurityAdmin", description: "Security and threat monitoring; lock/unlock accounts" },
    { roleId: 3, roleName: "Vault Manager", enumKey: "VaultManager", description: "Creates and manages vaults, classifications, and access permissions" },
    { roleId: 4, roleName: "Member", enumKey: "Member", description: "Standard user; upload, download, and share within granted permissions" },
    { roleId: 5, roleName: "Guest", enumKey: "Guest", description: "External user with time-limited access to shared resources only" },
    { roleId: 6, roleName: "Auditor", enumKey: "Auditor", description: "Compliance reviewer; read-only audit log access and chain verification" }
  ];

  const permissions = [
    { permissionId: 1, code: "USER_MANAGE", description: "Manage user accounts and profiles" },
    { permissionId: 2, code: "USER_LOCK", description: "Lock user accounts" },
    { permissionId: 3, code: "USER_UNLOCK", description: "Unlock user accounts" },
    { permissionId: 4, code: "ROLE_CHANGE", description: "Promote or demote user roles" },
    { permissionId: 5, code: "VAULT_CREATE", description: "Create document vaults" },
    { permissionId: 6, code: "VAULT_UPDATE", description: "Update owned vaults and set classifications" },
    { permissionId: 7, code: "FILE_VIEW", description: "View file metadata in permitted vaults" },
    { permissionId: 8, code: "FILE_UPLOAD", description: "Upload files to permitted vaults" },
    { permissionId: 9, code: "FILE_DOWNLOAD", description: "Download file content from permitted vaults" },
    { permissionId: 10, code: "FILE_SHARE", description: "Generate temporary sharing links for files" },
    { permissionId: 11, code: "THREAT_VIEW", description: "View security dashboard and threat event telemetry" },
    { permissionId: 12, code: "AUDIT_VIEW", description: "View audit logs" },
    { permissionId: 13, code: "AUDIT_VERIFY", description: "Verify cryptographic audit hash chain integrity" }
  ];

  const rolePermissions = {
    1: permissions.map(p => p.code),
    2: ["USER_LOCK", "USER_UNLOCK", "THREAT_VIEW", "AUDIT_VIEW", "AUDIT_VERIFY"],
    3: ["VAULT_CREATE", "VAULT_UPDATE", "FILE_VIEW", "FILE_UPLOAD", "FILE_DOWNLOAD", "FILE_SHARE"],
    4: ["FILE_VIEW", "FILE_UPLOAD", "FILE_DOWNLOAD", "FILE_SHARE"],
    5: ["FILE_VIEW", "FILE_DOWNLOAD"],
    6: ["AUDIT_VIEW", "AUDIT_VERIFY", "THREAT_VIEW"]
  };

  const users = [
    {
      userId: 1, fullName: "Super User Admin", email: "admin@fortress.local",
      demoPassword: "Admin@Fortress2026!", roleId: 1, status: "Active",
      expiryDate: null, threatScore: 0, isSystemAccount: true,
      createdAt: hoursAgo(240), lastLoginAt: minsAgo(25)
    },
    {
      userId: 2, fullName: "Ayesha Siddiqui", email: "secadmin@fortress.local",
      demoPassword: "SecAdmin@2026!", roleId: 2, status: "Active",
      expiryDate: null, threatScore: 5, isSystemAccount: false,
      createdAt: hoursAgo(180), lastLoginAt: hoursAgo(1)
    },
    {
      userId: 3, fullName: "Hamza Tariq", email: "vaultmgr@fortress.local",
      demoPassword: "VaultMgr@2026!", roleId: 3, status: "Active",
      expiryDate: null, threatScore: 10, isSystemAccount: false,
      createdAt: hoursAgo(160), lastLoginAt: hoursAgo(2)
    },
    {
      userId: 4, fullName: "Zainab Malik", email: "member@fortress.local",
      demoPassword: "Member@2026!", roleId: 4, status: "Active",
      expiryDate: null, threatScore: 15, isSystemAccount: false,
      createdAt: hoursAgo(120), lastLoginAt: minsAgo(45)
    },
    {
      userId: 5, fullName: "Omar Farooq (Guest)", email: "guest@fortress.local",
      demoPassword: "Guest@2026!", roleId: 5, status: "Active",
      expiryDate: hoursFromNow(48), threatScore: 0, isSystemAccount: false,
      createdAt: hoursAgo(12), lastLoginAt: hoursAgo(3)
    },
    {
      userId: 6, fullName: "Sara Nadeem", email: "auditor@fortress.local",
      demoPassword: "Auditor@2026!", roleId: 6, status: "Active",
      expiryDate: null, threatScore: 0, isSystemAccount: false,
      createdAt: hoursAgo(150), lastLoginAt: hoursAgo(4)
    },
    {
      userId: 7, fullName: "Bilal Ahmed", email: "bilal.suspect@fortress.local",
      demoPassword: "Member@2026!", roleId: 4, status: "Locked",
      expiryDate: null, threatScore: 75, isSystemAccount: false,
      createdAt: hoursAgo(90), lastLoginAt: hoursAgo(6)
    },
    {
      userId: 8, fullName: "Hira Raza", email: "hira.new@fortress.local",
      demoPassword: "Member@2026!", roleId: 4, status: "PendingVerification",
      expiryDate: null, threatScore: 0, isSystemAccount: false,
      createdAt: hoursAgo(2), lastLoginAt: null
    }
  ];

  const vaults = [
    {
      vaultId: 1, name: "Engineering Architecture Vault",
      description: "Core system blueprints, database diagrams, and technical RFCs.",
      classification: "Normal", ownerId: 3, isActive: true, createdAt: hoursAgo(140)
    },
    {
      vaultId: 2, name: "Finance & Payroll Records",
      description: "Quarterly financial statements, tax filings, and payroll audits.",
      classification: "Confidential", ownerId: 3, isActive: true, createdAt: hoursAgo(110)
    },
    {
      vaultId: 3, name: "Executive Board & Keys",
      description: "Top Secret strategic contracts and cryptographic recovery procedures.",
      classification: "TopSecret", ownerId: 1, isActive: true, createdAt: hoursAgo(100)
    },
    {
      vaultId: 4, name: "External Partner Briefings",
      description: "Shared project deliverables scoped for temporary guest review.",
      classification: "Confidential", ownerId: 3, isActive: true, createdAt: hoursAgo(48)
    }
  ];

  const vaultAccess = [
    { vaultId: 1, userId: 3, canView: true, canDownload: true, canUpload: true, canShare: true, grantedAt: hoursAgo(140), grantedBy: 3 },
    { vaultId: 2, userId: 3, canView: true, canDownload: true, canUpload: true, canShare: true, grantedAt: hoursAgo(110), grantedBy: 3 },
    { vaultId: 4, userId: 3, canView: true, canDownload: true, canUpload: true, canShare: true, grantedAt: hoursAgo(48), grantedBy: 3 },
    { vaultId: 1, userId: 4, canView: true, canDownload: true, canUpload: true, canShare: true, grantedAt: hoursAgo(100), grantedBy: 3 },
    { vaultId: 2, userId: 4, canView: true, canDownload: true, canUpload: false, canShare: false, grantedAt: hoursAgo(90), grantedBy: 3 },
    { vaultId: 3, userId: 3, canView: true, canDownload: true, canUpload: false, canShare: false, grantedAt: hoursAgo(80), grantedBy: 1 },
    { vaultId: 4, userId: 5, canView: true, canDownload: true, canUpload: false, canShare: false, grantedAt: hoursAgo(12), grantedBy: 3 }
  ];

  const files = [
    {
      fileId: 1, vaultId: 1, fileName: "Fortress_System_Architecture.pdf",
      extension: ".pdf", contentType: "application/pdf", sizeBytes: 1482900,
      uploadedBy: 3, uploadedAt: hoursAgo(72), status: "Active",
      fileHashHex: deterministicHex("Fortress_System_Architecture.pdf_v2")
    },
    {
      fileId: 2, vaultId: 1, fileName: "Database_Normalization_Report.docx",
      extension: ".docx", contentType: "application/vnd.openxmlformats-officedocument.wordprocessingml.document", sizeBytes: 624120,
      uploadedBy: 4, uploadedAt: hoursAgo(36), status: "Active",
      fileHashHex: deterministicHex("Database_Normalization_Report.docx_v1")
    },
    {
      fileId: 3, vaultId: 2, fileName: "Q4_Budget_Summary.xlsx",
      extension: ".xlsx", contentType: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", sizeBytes: 418900,
      uploadedBy: 3, uploadedAt: hoursAgo(28), status: "Active",
      fileHashHex: deterministicHex("Q4_Budget_Summary.xlsx_v1")
    },
    {
      fileId: 4, vaultId: 3, fileName: "Root_HSM_Recovery_Protocol.pdf",
      extension: ".pdf", contentType: "application/pdf", sizeBytes: 912340,
      uploadedBy: 1, uploadedAt: hoursAgo(24), status: "Active",
      fileHashHex: deterministicHex("Root_HSM_Recovery_Protocol.pdf_v1")
    },
    {
      fileId: 5, vaultId: 4, fileName: "Vendor_Compliance_Checklist.pdf",
      extension: ".pdf", contentType: "application/pdf", sizeBytes: 356800,
      uploadedBy: 3, uploadedAt: hoursAgo(10), status: "Active",
      fileHashHex: deterministicHex("Vendor_Compliance_Checklist.pdf_v1")
    }
  ];

  const fileVersions = [
    { versionId: 1, fileId: 1, versionNumber: 1, sizeBytes: 1320400, fileHashHex: deterministicHex("Fortress_System_Architecture.pdf_v1"), uploadedBy: 3, uploadedAt: hoursAgo(96) },
    { versionId: 2, fileId: 1, versionNumber: 2, sizeBytes: 1482900, fileHashHex: files[0].fileHashHex, uploadedBy: 3, uploadedAt: hoursAgo(72) },
    { versionId: 3, fileId: 2, versionNumber: 1, sizeBytes: 624120, fileHashHex: files[1].fileHashHex, uploadedBy: 4, uploadedAt: hoursAgo(36) },
    { versionId: 4, fileId: 3, versionNumber: 1, sizeBytes: 418900, fileHashHex: files[2].fileHashHex, uploadedBy: 3, uploadedAt: hoursAgo(28) },
    { versionId: 5, fileId: 4, versionNumber: 1, sizeBytes: 912340, fileHashHex: files[3].fileHashHex, uploadedBy: 1, uploadedAt: hoursAgo(24) },
    { versionId: 6, fileId: 5, versionNumber: 1, sizeBytes: 356800, fileHashHex: files[4].fileHashHex, uploadedBy: 3, uploadedAt: hoursAgo(10) }
  ];

  const shareLinks = [
    {
      linkId: 1, fileId: 5, rawToken: "demo-guest-token-9f8e7d6c5b4a3210",
      createdBy: 3, createdAt: hoursAgo(10), expiresAt: hoursFromNow(48),
      maxViews: 5, viewsUsed: 1, isRevoked: false
    },
    {
      linkId: 2, fileId: 1, rawToken: "demo-arch-token-1a2b3c4d5e6f7788",
      createdBy: 4, createdAt: hoursAgo(2), expiresAt: minsFromNow(35),
      maxViews: 3, viewsUsed: 1, isRevoked: false
    },
    {
      linkId: 3, fileId: 3, rawToken: "demo-expired-token-00112233445566",
      createdBy: 3, createdAt: hoursAgo(16), expiresAt: hoursAgo(12),
      maxViews: 2, viewsUsed: 2, isRevoked: false
    }
  ];

  const guestInvitations = [
    {
      invitationId: 1, linkId: 1, guestEmail: "guest@fortress.local",
      guestUserId: 5, invitedAt: hoursAgo(10), acceptedAt: hoursAgo(9), status: "Accepted"
    },
    {
      invitationId: 2, linkId: 2, guestEmail: "external.reviewer@partner.org",
      guestUserId: null, invitedAt: hoursAgo(2), acceptedAt: null, status: "Pending"
    }
  ];

  const threatRules = [
    { eventType: "WRONG_PASSWORD", points: 10, isEnabled: true, description: "Incorrect password entered during authentication", updatedAt: hoursAgo(200) },
    { eventType: "WRONG_OTP", points: 15, isEnabled: true, description: "Incorrect OTP code entered", updatedAt: hoursAgo(200) },
    { eventType: "UNUSUAL_HOUR", points: 10, isEnabled: true, description: "Login activity outside normal business hours", updatedAt: hoursAgo(200) },
    { eventType: "EXCESS_DOWNLOAD", points: 25, isEnabled: true, description: "More than 5 file downloads in 2 minutes", updatedAt: hoursAgo(200) },
    { eventType: "ACCESS_DENIED", points: 5, isEnabled: true, description: "Authorization check failed in AccessGuard", updatedAt: hoursAgo(200) },
    { eventType: "NEW_DEVICE", points: 10, isEnabled: true, description: "Login from an unrecognized device or IP", updatedAt: hoursAgo(200) },
    { eventType: "EXPIRED_SHARE", points: 10, isEnabled: true, description: "Attempted access to an expired or exhausted share link", updatedAt: hoursAgo(200) }
  ];

  const threatEvents = [
    { eventId: 1, userId: 7, eventType: "WRONG_PASSWORD", points: 10, description: "Failed password attempt #1 from Unknown-PC", createdAt: hoursAgo(7) },
    { eventId: 2, userId: 7, eventType: "WRONG_OTP", points: 15, description: "Invalid login OTP entered", createdAt: hoursAgo(6.8) },
    { eventId: 3, userId: 7, eventType: "EXCESS_DOWNLOAD", points: 25, description: "Rapid file download burst (>5 in 2 min)", createdAt: hoursAgo(6.5) },
    { eventId: 4, userId: 7, eventType: "EXCESS_DOWNLOAD", points: 25, description: "Second download burst triggered automatic lock at 75 pts", createdAt: hoursAgo(6.1) },
    { eventId: 5, userId: 4, eventType: "WRONG_OTP", points: 15, description: "One mistyped step-up OTP attempt", createdAt: hoursAgo(3) },
    { eventId: 6, userId: 3, eventType: "NEW_DEVICE", points: 10, description: "Login from Desktop-Lab-04", createdAt: hoursAgo(5) },
    { eventId: 7, userId: 2, eventType: "ACCESS_DENIED", points: 5, description: "Denied access to VaultId:3 content", createdAt: hoursAgo(4) }
  ];

  const loginAttempts = [
    { attemptId: 1, userId: 1, email: "admin@fortress.local", success: true, timestamp: minsAgo(25), deviceName: "Win11-Workstation", ipAddress: "127.0.0.1" },
    { attemptId: 2, userId: 7, email: "bilal.suspect@fortress.local", success: false, timestamp: hoursAgo(7), deviceName: "Unknown-PC", ipAddress: "192.168.1.44" },
    { attemptId: 3, userId: 4, email: "member@fortress.local", success: true, timestamp: minsAgo(45), deviceName: "Laptop-Zainab", ipAddress: "192.168.1.18" },
    { attemptId: 4, userId: 3, email: "vaultmgr@fortress.local", success: true, timestamp: hoursAgo(2), deviceName: "Desktop-Lab-04", ipAddress: "192.168.1.22" }
  ];

  const userSessions = [
    { sessionId: "b9c210e4-8401-4d9a-a2d1-901a32100001", userId: 1, deviceName: "Win11-Workstation", createdAt: minsAgo(25), expiresAt: hoursFromNow(11), lastActivityAt: minsAgo(5), isRevoked: false },
    { sessionId: "c1a940b2-5120-4781-94c3-881b21900004", userId: 4, deviceName: "Laptop-Zainab", createdAt: minsAgo(45), expiresAt: hoursFromNow(10), lastActivityAt: minsAgo(12), isRevoked: false }
  ];

  const rawAuditSeeds = [
    { timestamp: hoursAgo(24), userId: 1, action: "VAULT_CREATE", resource: "VaultId:3|Name:Executive Board & Keys", result: "Allowed", ipOrDevice: "Win11-Workstation", isOverride: true },
    { timestamp: hoursAgo(12), userId: 3, action: "FILE_UPLOAD", resource: "Vendor_Compliance_Checklist.pdf", result: "Allowed", ipOrDevice: "Desktop-Lab-04", isOverride: false },
    { timestamp: hoursAgo(6.1), userId: 7, action: "ACCOUNT_AUTO_LOCKED", resource: "ThreatScore: 75 crossed critical threshold", result: "Allowed", ipOrDevice: "ThreatEngine", isOverride: false },
    { timestamp: hoursAgo(4), userId: 2, action: "FILE_VIEW", resource: "VaultId:3", result: "Denied", ipOrDevice: "SecOps-Console", isOverride: false },
    { timestamp: hoursAgo(2), userId: 4, action: "SHARE_LINK_CREATED", resource: "FileId:1|LinkId:2", result: "Allowed", ipOrDevice: "Laptop-Zainab", isOverride: false },
    { timestamp: minsAgo(25), userId: 1, action: "LOGIN_SUCCESS", resource: "admin@fortress.local", result: "Allowed", ipOrDevice: "Win11-Workstation", isOverride: false }
  ];

  const auditLog = [];
  let prevHash = "0".repeat(64);
  rawAuditSeeds.forEach((seed, idx) => {
    const entry = {
      logId: idx + 1,
      ...seed,
      prevHash
    };
    entry.entryHash = computeCanonicalAuditHash(entry, prevHash);
    prevHash = entry.entryHash;
    auditLog.push(entry);
  });

  const emailNotifications = [
    { notificationId: 1, userId: 1, email: "admin@fortress.local", notificationType: "SECURITY_ALERT", subject: "[CRITICAL SECURITY ALERT] Account Locked: bilal.suspect@fortress.local", status: "Sent", createdAt: hoursAgo(6.1), sentAt: hoursAgo(6.1), errorMessage: null },
    { notificationId: 2, userId: 5, email: "guest@fortress.local", notificationType: "GUEST_INVITE", subject: "You have been invited to view Vendor_Compliance_Checklist.pdf", status: "Sent", createdAt: hoursAgo(10), sentAt: hoursAgo(10), errorMessage: null },
    { notificationId: 3, userId: 4, email: "member@fortress.local", notificationType: "OTP_LOGIN", subject: "Fortress Security Verification Code", status: "Sent", createdAt: minsAgo(46), sentAt: minsAgo(46), errorMessage: null },
    { notificationId: 4, userId: 8, email: "hira.new@fortress.local", notificationType: "OTP_REGISTER", subject: "Verify your Fortress Account", status: "Pending", createdAt: hoursAgo(2), sentAt: null, errorMessage: null }
  ];

  const systemSettings = [
    { settingId: 1, settingKey: "OTP_EXPIRY_MINUTES", settingValue: "5", description: "OTP validity duration in minutes", updatedAt: hoursAgo(200) },
    { settingId: 2, settingKey: "OTP_MAX_ATTEMPTS", settingValue: "3", description: "Maximum invalid verification attempts allowed per OTP", updatedAt: hoursAgo(200) },
    { settingId: 3, settingKey: "OTP_RESEND_COOLDOWN", settingValue: "60", description: "Cooldown in seconds required before requesting a new OTP", updatedAt: hoursAgo(200) },
    { settingId: 4, settingKey: "THREAT_SUSPICIOUS_LIMIT", settingValue: "40", description: "Threshold at which user requires step-up verification", updatedAt: hoursAgo(200) },
    { settingId: 5, settingKey: "THREAT_CRITICAL_LIMIT", settingValue: "70", description: "Threshold at which user account is locked automatically", updatedAt: hoursAgo(200) },
    { settingId: 6, settingKey: "SHARE_LINK_DURATION", settingValue: "10", description: "Default lifetime for temporary share links in minutes", updatedAt: hoursAgo(200) }
  ];

  return {
    roles,
    permissions,
    rolePermissions,
    users,
    vaults,
    vaultAccess,
    files,
    fileVersions,
    shareLinks,
    guestInvitations,
    threatRules,
    threatEvents,
    loginAttempts,
    userSessions,
    auditLog,
    emailNotifications,
    systemSettings,
    tamperBackup: null
  };
}

export function getDb() {
  const raw = localStorage.getItem(DB_KEY);
  if (!raw) {
    const initial = createInitialDb();
    localStorage.setItem(DB_KEY, JSON.stringify(initial));
    return initial;
  }
  try {
    return JSON.parse(raw);
  } catch {
    const initial = createInitialDb();
    localStorage.setItem(DB_KEY, JSON.stringify(initial));
    return initial;
  }
}

export function saveDb(db) {
  localStorage.setItem(DB_KEY, JSON.stringify(db));
}

export function resetDemoDb() {
  const fresh = createInitialDb();
  saveDb(fresh);
  return fresh;
}
