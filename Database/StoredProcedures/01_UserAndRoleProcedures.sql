-- ============================================================================
-- STORED PROCEDURES: User & Role Management
-- MODULES: Module01_UserRoleManagement, Module02_Authentication
-- ============================================================================

USE FortressDB;
GO

-- 1. sp_RegisterUser
CREATE OR ALTER PROCEDURE dbo.sp_RegisterUser
    @FullName     NVARCHAR(100),
    @Email        NVARCHAR(254),
    @PasswordHash VARBINARY(64),
    @Salt         VARBINARY(32),
    @RoleId       INT,
    @NewUserId    INT OUTPUT
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;

    DECLARE @NormalizedEmail NVARCHAR(254) = UPPER(LTRIM(RTRIM(@Email)));

    IF EXISTS (SELECT 1 FROM dbo.Users WHERE EmailNormalized = @NormalizedEmail)
    BEGIN
        THROW 51001, 'An account with this email already exists.', 1;
    END

    BEGIN TRANSACTION;
    BEGIN TRY
        INSERT INTO dbo.Users
        (
            FullName, Email, EmailNormalized, PasswordHash, Salt,
            RoleId, Status, ExpiryDate, ThreatScore, IsSystemAccount, CreatedAt
        )
        VALUES
        (
            @FullName, @Email, @NormalizedEmail, @PasswordHash, @Salt,
            @RoleId, 'PendingVerification', NULL, 0, 0, SYSUTCDATETIME()
        );

        SET @NewUserId = SCOPE_IDENTITY();
        COMMIT TRANSACTION;
    END TRY
    BEGIN CATCH
        IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION;
        THROW;
    END CATCH
END;
GO

-- 2. sp_LockUser
CREATE OR ALTER PROCEDURE dbo.sp_LockUser
    @TargetUserId INT,
    @PerformedBy  INT,
    @Reason       NVARCHAR(250)
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;

    -- Protect Super User from being locked
    IF EXISTS (SELECT 1 FROM dbo.Users WHERE UserId = @TargetUserId AND IsSystemAccount = 1)
    BEGIN
        THROW 51002, 'The system Super User cannot be locked.', 1;
    END

    BEGIN TRANSACTION;
    BEGIN TRY
        UPDATE dbo.Users
        SET Status = 'Locked', UpdatedAt = SYSUTCDATETIME()
        WHERE UserId = @TargetUserId;

        -- Invalidate active sessions
        UPDATE dbo.UserSessions
        SET IsRevoked = 1
        WHERE UserId = @TargetUserId;

        COMMIT TRANSACTION;
    END TRY
    BEGIN CATCH
        IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION;
        THROW;
    END CATCH
END;
GO

-- 3. sp_UnlockUser
CREATE OR ALTER PROCEDURE dbo.sp_UnlockUser
    @TargetUserId     INT,
    @PerformedBy      INT,
    @ResetThreatScore BIT = 1
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;

    BEGIN TRANSACTION;
    BEGIN TRY
        UPDATE dbo.Users
        SET Status      = 'Active',
            ThreatScore = CASE WHEN @ResetThreatScore = 1 THEN 0 ELSE ThreatScore END,
            UpdatedAt   = SYSUTCDATETIME()
        WHERE UserId = @TargetUserId;

        COMMIT TRANSACTION;
    END TRY
    BEGIN CATCH
        IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION;
        THROW;
    END CATCH
END;
GO

-- 4. sp_GetUserPermissions
CREATE OR ALTER PROCEDURE dbo.sp_GetUserPermissions
    @UserId INT
AS
BEGIN
    SET NOCOUNT ON;

    SELECT DISTINCT
        P.PermissionId,
        P.Code,
        P.Description
    FROM dbo.Users U
    INNER JOIN dbo.Roles R           ON U.RoleId = R.RoleId
    INNER JOIN dbo.RolePermissions RP ON R.RoleId = RP.RoleId
    INNER JOIN dbo.Permissions P     ON RP.PermissionId = P.PermissionId
    WHERE U.UserId = @UserId;
END;
GO
