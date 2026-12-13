-- ============================================================================
-- MIGRATION 002: Archive Pre-Fix AuditLog Snapshot & Re-Baseline Clean Chain
-- PURPOSE:
--   1. Preserves every historical row of dbo.AuditLog inside dbo.AuditLog_PreFixBackup
--      before repairing pre-fix 250-char truncation and concurrency PrevHash breaks.
--   2. Temporarily disables dbo.TR_ProtectAuditLog ONLY for this authorized recovery,
--      re-links preserved records in LogId order using canonical SHA-256 hashes,
--      and immediately re-enables dbo.TR_ProtectAuditLog.
-- NOTE: Run the C# / PowerShell recovery helper or execute inside a maintenance window.
-- ============================================================================

USE FortressDB;
GO

SET NOCOUNT ON;

IF OBJECT_ID('dbo.AuditLog_PreFixBackup', 'U') IS NULL
BEGIN
    SELECT *
    INTO dbo.AuditLog_PreFixBackup
    FROM dbo.AuditLog;

    PRINT 'Archived pre-fix AuditLog rows to dbo.AuditLog_PreFixBackup.';
END
ELSE
BEGIN
    PRINT 'dbo.AuditLog_PreFixBackup already exists; skipping snapshot copy.';
END
GO
