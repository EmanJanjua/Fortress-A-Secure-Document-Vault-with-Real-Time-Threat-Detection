-- ============================================================================
-- SCRIPT 06: CreateViews.sql
-- PROJECT: Fortress - Secure Document Vault with Threat Detection
-- DESCRIPTION: Database views for security dashboards, audit reports, and vault activity.
-- ============================================================================

USE FortressDB;
GO

-- ----------------------------------------------------------------------------
-- View 1: vw_ThreatDashboard
-- Provides live threat metrics, high-risk users, and recent security events
-- ----------------------------------------------------------------------------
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

-- ----------------------------------------------------------------------------
-- View 2: vw_VaultActivity
-- Aggregates storage statistics and active file counts per vault
-- ----------------------------------------------------------------------------
CREATE OR ALTER VIEW dbo.vw_VaultActivity
AS
SELECT
    V.VaultId,
    V.Name AS VaultName,
    V.Classification,
    V.IsActive,
    Owner.FullName AS OwnerName,
    Owner.Email AS OwnerEmail,
    V.CreatedAt,
    COUNT(F.FileId) AS TotalFiles,
    ISNULL(SUM(F.SizeBytes), 0) AS TotalSizeBytes,
    MAX(F.UploadedAt) AS LastFileUploadedAt
FROM dbo.Vaults V
INNER JOIN dbo.Users Owner ON V.OwnerId = Owner.UserId
LEFT JOIN dbo.Files F ON V.VaultId = F.VaultId AND F.Status = 'Active'
GROUP BY
    V.VaultId, V.Name, V.Classification, V.IsActive, Owner.FullName, Owner.Email, V.CreatedAt;
GO

-- ----------------------------------------------------------------------------
-- View 3: vw_ActiveShareLinks
-- Shows unexpired, unrevoked temporary share links with remaining views
-- ----------------------------------------------------------------------------
CREATE OR ALTER VIEW dbo.vw_ActiveShareLinks
AS
SELECT
    SL.LinkId,
    SL.FileId,
    F.FileName,
    F.SizeBytes,
    V.Name AS VaultName,
    Creator.FullName AS CreatedByName,
    Creator.Email AS CreatedByEmail,
    SL.CreatedAt,
    SL.ExpiresAt,
    SL.MaxViews,
    SL.ViewsUsed,
    (SL.MaxViews - SL.ViewsUsed) AS ViewsRemaining,
    DATEDIFF(MINUTE, SYSUTCDATETIME(), SL.ExpiresAt) AS MinutesRemaining
FROM dbo.ShareLinks SL
INNER JOIN dbo.Files F ON SL.FileId = F.FileId
INNER JOIN dbo.Vaults V ON F.VaultId = V.VaultId
INNER JOIN dbo.Users Creator ON SL.CreatedBy = Creator.UserId
WHERE SL.IsRevoked = 0
  AND SL.ExpiresAt > SYSUTCDATETIME()
  AND SL.ViewsUsed < SL.MaxViews;
GO

-- ----------------------------------------------------------------------------
-- View 4: vw_AuditorLog
-- Read-only compliance view for Auditor role; strictly hides sensitive hashes,
-- password salts, and physical file storage paths.
-- ----------------------------------------------------------------------------
CREATE OR ALTER VIEW dbo.vw_AuditorLog
AS
SELECT
    AL.LogId,
    AL.Timestamp,
    AL.UserId,
    ISNULL(U.FullName, 'SYSTEM / ANONYMOUS') AS PerformedBy,
    ISNULL(U.Email, 'N/A') AS PerformerEmail,
    ISNULL(R.RoleName, 'N/A') AS PerformerRole,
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

PRINT 'All views created successfully.';
GO
