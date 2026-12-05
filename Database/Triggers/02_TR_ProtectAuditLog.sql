-- ============================================================================
-- TRIGGER 02: dbo.TR_ProtectAuditLog
-- MODULE: Module13_AuditLogging / Module14_AuditHashChain
-- DESCRIPTION: Enforces append-only AuditLog integrity at database level.
-- ============================================================================

USE FortressDB;
GO

CREATE OR ALTER TRIGGER dbo.TR_ProtectAuditLog
ON dbo.AuditLog
AFTER UPDATE, DELETE
AS
BEGIN
    SET NOCOUNT ON;

    ROLLBACK TRANSACTION;
    THROW 50002, 'CRITICAL SECURITY VIOLATION: AuditLog is append-only. Modification and deletion are strictly prohibited.', 1;
END;
GO
