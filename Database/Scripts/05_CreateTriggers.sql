-- ============================================================================
-- SCRIPT 05: CreateTriggers.sql
-- PROJECT: Fortress - Secure Document Vault with Threat Detection
-- DESCRIPTION: Database security triggers for Super User, AuditLog, and Auto-Lock.
-- ============================================================================

USE FortressDB;
GO

-- ----------------------------------------------------------------------------
-- Trigger 1: Protect Super User against deletion or demotion
-- ----------------------------------------------------------------------------
CREATE OR ALTER TRIGGER dbo.TR_ProtectSuperUser
ON dbo.Users
AFTER UPDATE, DELETE
AS
BEGIN
    SET NOCOUNT ON;

    -- Check if any system account (Super User) was deleted or had role/system flag altered
    IF EXISTS
    (
        SELECT 1
        FROM deleted d
        LEFT JOIN inserted i ON d.UserId = i.UserId
        WHERE d.IsSystemAccount = 1
          AND
          (
              i.UserId IS NULL                     -- Deletion attempted
              OR i.RoleId <> d.RoleId              -- Demotion / Role change attempted
              OR i.IsSystemAccount <> 1            -- System account flag removal attempted
          )
    )
    BEGIN
        ROLLBACK TRANSACTION;
        THROW 50001, 'CRITICAL SECURITY VIOLATION: The Super User cannot be deleted or demoted.', 1;
    END
END;
GO

-- ----------------------------------------------------------------------------
-- Trigger 2: Protect AuditLog against modification or deletion (Tamper-Evidence)
-- ----------------------------------------------------------------------------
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

-- ----------------------------------------------------------------------------
-- Trigger 3: Enforce critical threat-score account locking
-- ----------------------------------------------------------------------------
CREATE OR ALTER TRIGGER dbo.TR_EnforceThreatLockout
ON dbo.Users
AFTER UPDATE
AS
BEGIN
    SET NOCOUNT ON;

    -- Avoid recursive trigger loop
    IF TRIGGER_NESTLEVEL() > 1 RETURN;

    -- Check if ThreatScore reached or exceeded critical threshold (>= 70) and account is not yet locked
    IF EXISTS
    (
        SELECT 1
        FROM inserted i
        JOIN deleted d ON i.UserId = d.UserId
        WHERE i.ThreatScore >= 70
          AND i.Status NOT IN ('Locked', 'Disabled')
          AND i.IsSystemAccount = 0
    )
    BEGIN
        UPDATE U
        SET U.Status = 'Locked',
            U.UpdatedAt = SYSUTCDATETIME()
        FROM dbo.Users U
        INNER JOIN inserted i ON U.UserId = i.UserId
        WHERE i.ThreatScore >= 70
          AND i.Status NOT IN ('Locked', 'Disabled')
          AND i.IsSystemAccount = 0;

        -- Invalidate user sessions
        UPDATE S
        SET S.IsRevoked = 1
        FROM dbo.UserSessions S
        INNER JOIN inserted i ON S.UserId = i.UserId
        WHERE i.ThreatScore >= 70
          AND i.IsSystemAccount = 0;
    END
END;
GO

PRINT 'All security triggers created successfully.';
GO
