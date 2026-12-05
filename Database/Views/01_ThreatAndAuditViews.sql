-- ============================================================================
-- VIEWS: Security Telemetry & Compliance Audit Views
-- MODULES: Module11_ThreatDetection, Module13_AuditLogging, Module16_DashboardAnalytics
-- ============================================================================

USE FortressDB;
GO

-- 1. vw_ThreatDashboard
CREATE OR ALTER VIEW dbo.vw_ThreatDashboard
AS
SELECT
    U.UserId,
    U.FullName,
    U.Email,
    R.RoleName,
    U.ThreatScore,
    U.Status,
    CASE
        WHEN U.ThreatScore >= 70 THEN 'Critical'
        WHEN U.ThreatScore >= 40 THEN 'Suspicious'
        ELSE 'Normal'
    END AS ThreatLevel,
    U.LastLoginAt,
    ISNULL(RecentEvents.EventCount, 0) AS TotalThreatEventsInLast24h
FROM dbo.Users U
INNER JOIN dbo.Roles R ON U.RoleId = R.RoleId
OUTER APPLY
(
    SELECT COUNT(*) AS EventCount
    FROM dbo.ThreatEvents TE
    WHERE TE.UserId = U.UserId
      AND TE.CreatedAt >= DATEADD(HOUR, -24, SYSUTCDATETIME())
) RecentEvents;
GO

-- 2. vw_AuditorLog (Strictly hides password hashes, salts, and physical storage paths)
CREATE OR ALTER VIEW dbo.vw_AuditorLog
AS
SELECT
    AL.LogId,
    AL.Timestamp,
    AL.UserId,
    ISNULL(U.FullName, 'SYSTEM / ANONYMOUS') AS PerformedBy,
    ISNULL(U.Email, 'N/A')                   AS PerformerEmail,
    ISNULL(R.RoleName, 'N/A')                AS PerformerRole,
    AL.Action,
    AL.Resource,
    AL.Result,
    AL.IpOrDevice,
    AL.IsOverride,
    AL.PrevHash,
    AL.EntryHash
FROM dbo.AuditLog AL
LEFT JOIN dbo.Users U ON AL.UserId = U.UserId
LEFT JOIN dbo.Roles R ON U.RoleId = R.RoleId;
GO
