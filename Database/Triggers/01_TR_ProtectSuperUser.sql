-- ============================================================================
-- TRIGGER 01: dbo.TR_ProtectSuperUser
-- MODULE: Module01_UserRoleManagement
-- DESCRIPTION: Protects the single active Super User account from deletion,
--              demotion, deactivation, or unauthorized RoleId=1 elevation.
--              Permits controlled Super User replacement ONLY inside
--              dbo.sp_ReplaceSuperUser running under internal principal
--              FortressSuccessionInternal.
-- ============================================================================

USE FortressDB;
GO

SET ANSI_NULLS ON;
SET QUOTED_IDENTIFIER ON;
GO

CREATE OR ALTER TRIGGER dbo.TR_ProtectSuperUser
ON dbo.Users
AFTER INSERT, UPDATE, DELETE
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @IsInternalSuccession BIT = CASE WHEN USER_NAME() = N'FortressSuccessionInternal' THEN 1 ELSE 0 END;

    -- 1. Always block deleting any protected Super User row
    IF EXISTS (SELECT 1 FROM deleted d LEFT JOIN inserted i ON d.UserId = i.UserId WHERE d.IsSystemAccount = 1 AND i.UserId IS NULL)
    BEGIN
        ROLLBACK TRANSACTION;
        THROW 50001, 'CRITICAL SECURITY VIOLATION: The Super User cannot be deleted.', 1;
    END

    -- 2. Block granting RoleId = 1 (Super User) to a non-system user or creating duplicate system accounts
    IF @IsInternalSuccession = 0
       AND EXISTS (SELECT 1 FROM inserted i WHERE i.RoleId = 1 AND i.IsSystemAccount = 0)
    BEGIN
        ROLLBACK TRANSACTION;
        THROW 50001, 'CRITICAL SECURITY VIOLATION: Cannot assign the Super User role outside authorized Super User bootstrap or replacement.', 1;
    END

    IF @IsInternalSuccession = 0
       AND EXISTS
       (
           SELECT 1
           FROM deleted d
           INNER JOIN inserted i ON d.UserId = i.UserId
           WHERE d.IsSystemAccount = 0
             AND i.IsSystemAccount = 1
       ) -- Any UPDATE promoting a row to IsSystemAccount = 1 outside sp_ReplaceSuperUser
    BEGIN
        ROLLBACK TRANSACTION;
        THROW 50001, 'CRITICAL SECURITY VIOLATION: Super User promotion is only allowed via dbo.sp_ReplaceSuperUser.', 1;
    END

    -- 3. Block demoting, deactivating, or altering RoleId/IsSystemAccount/Status/SystemId on the active Super User outside sp_ReplaceSuperUser
    IF @IsInternalSuccession = 0
       AND EXISTS
       (
           SELECT 1
           FROM deleted d
           INNER JOIN inserted i ON d.UserId = i.UserId
           WHERE d.IsSystemAccount = 1
             AND
             (
                 i.RoleId <> d.RoleId
                 OR i.IsSystemAccount <> 1
                 OR i.Status <> 'Active'
                 OR ISNULL(LTRIM(RTRIM(i.SystemId)), '') = ''
                 OR ISNULL(i.SystemId, '') <> ISNULL(d.SystemId, '')
             )
       )
    BEGIN
        ROLLBACK TRANSACTION;
        THROW 50001, 'CRITICAL SECURITY VIOLATION: The Super User cannot be demoted, deactivated, or stripped of its System ID.', 1;
    END
END;
GO
