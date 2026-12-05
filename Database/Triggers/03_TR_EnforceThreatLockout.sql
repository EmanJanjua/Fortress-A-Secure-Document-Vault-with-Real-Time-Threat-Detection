-- ============================================================================
-- TRIGGER 03: dbo.TR_EnforceThreatLockout
-- MODULE: Module12_ThreatScoring
-- DESCRIPTION: Automatically locks non-system accounts and revokes sessions
--              if ThreatScore reaches or exceeds 70.
-- ============================================================================

USE FortressDB;
GO

CREATE OR ALTER TRIGGER dbo.TR_EnforceThreatLockout
ON dbo.Users
AFTER UPDATE
AS
BEGIN
    SET NOCOUNT ON;

    IF TRIGGER_NESTLEVEL() > 1 RETURN;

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
        SET U.Status    = 'Locked',
            U.UpdatedAt = SYSUTCDATETIME()
        FROM dbo.Users U
        INNER JOIN inserted i ON U.UserId = i.UserId
        WHERE i.ThreatScore >= 70
          AND i.Status NOT IN ('Locked', 'Disabled')
          AND i.IsSystemAccount = 0;

        UPDATE S
        SET S.IsRevoked = 1
        FROM dbo.UserSessions S
        INNER JOIN inserted i ON S.UserId = i.UserId
        WHERE i.ThreatScore >= 70
          AND i.IsSystemAccount = 0;
    END
END;
GO
