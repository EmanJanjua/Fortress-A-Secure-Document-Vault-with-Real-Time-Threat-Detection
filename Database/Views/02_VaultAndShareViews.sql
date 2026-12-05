-- ============================================================================
-- VIEWS: Vault Activity & Active Share Links
-- MODULES: Module06_VaultManagement, Module09_SecureFileSharing, Module16_DashboardAnalytics
-- ============================================================================

USE FortressDB;
GO

-- 1. vw_VaultActivity
CREATE OR ALTER VIEW dbo.vw_VaultActivity
AS
SELECT
    V.VaultId,
    V.Name        AS VaultName,
    V.Classification,
    V.IsActive,
    Owner.FullName AS OwnerName,
    Owner.Email    AS OwnerEmail,
    V.CreatedAt,
    COUNT(F.FileId)             AS TotalFiles,
    ISNULL(SUM(F.SizeBytes), 0) AS TotalSizeBytes,
    MAX(F.UploadedAt)           AS LastFileUploadedAt
FROM dbo.Vaults V
INNER JOIN dbo.Users Owner ON V.OwnerId = Owner.UserId
LEFT  JOIN dbo.Files F     ON V.VaultId = F.VaultId AND F.Status = 'Active'
GROUP BY
    V.VaultId, V.Name, V.Classification, V.IsActive, Owner.FullName, Owner.Email, V.CreatedAt;
GO

-- 2. vw_ActiveShareLinks
CREATE OR ALTER VIEW dbo.vw_ActiveShareLinks
AS
SELECT
    SL.LinkId,
    SL.FileId,
    F.FileName,
    F.SizeBytes,
    V.Name            AS VaultName,
    Creator.FullName  AS CreatedByName,
    Creator.Email     AS CreatedByEmail,
    SL.CreatedAt,
    SL.ExpiresAt,
    SL.MaxViews,
    SL.ViewsUsed,
    (SL.MaxViews - SL.ViewsUsed) AS ViewsRemaining,
    DATEDIFF(MINUTE, SYSUTCDATETIME(), SL.ExpiresAt) AS MinutesRemaining
FROM dbo.ShareLinks SL
INNER JOIN dbo.Files F     ON SL.FileId = F.FileId
INNER JOIN dbo.Vaults V    ON F.VaultId = V.VaultId
INNER JOIN dbo.Users Creator ON SL.CreatedBy = Creator.UserId
WHERE SL.IsRevoked = 0
  AND SL.ExpiresAt > SYSUTCDATETIME()
  AND SL.ViewsUsed < SL.MaxViews;
GO
