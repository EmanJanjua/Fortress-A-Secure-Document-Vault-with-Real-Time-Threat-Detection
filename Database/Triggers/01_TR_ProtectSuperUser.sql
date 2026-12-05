-- ============================================================================
-- TRIGGER 01: dbo.TR_ProtectSuperUser
-- MODULE: Module01_UserRoleManagement
-- DESCRIPTION: Prevents deleting, demoting, or clearing IsSystemAccount on
--              the bootstrap Super User.
-- ============================================================================

USE FortressDB;
GO

CREATE OR ALTER TRIGGER dbo.TR_ProtectSuperUser
ON dbo.Users
AFTER UPDATE, DELETE
AS
BEGIN
    SET NOCOUNT ON;

    IF EXISTS
    (
        SELECT 1
        FROM deleted d
        LEFT JOIN inserted i ON d.UserId = i.UserId
        WHERE d.IsSystemAccount = 1
          AND
          (
              i.UserId IS NULL
              OR i.RoleId <> d.RoleId
              OR i.IsSystemAccount <> 1
          )
    )
    BEGIN
        ROLLBACK TRANSACTION;
        THROW 50001, 'CRITICAL SECURITY VIOLATION: The Super User cannot be deleted or demoted.', 1;
    END
END;
GO
