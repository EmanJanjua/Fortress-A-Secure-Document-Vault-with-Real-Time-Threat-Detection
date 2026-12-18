-- ============================================================================
-- STORED PROCEDURES: User & Role Management
-- MODULES: Module01_UserRoleManagement, Module02_Authentication
-- ============================================================================

USE FortressDB;
GO

SET ANSI_NULLS ON;
SET QUOTED_IDENTIFIER ON;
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

-- 5. sp_ReplaceSuperUser (Runs strictly under internal principal FortressSuccessionInternal)
IF DATABASE_PRINCIPAL_ID('FortressSuccessionInternal') IS NULL
    CREATE USER FortressSuccessionInternal WITHOUT LOGIN;

GRANT SELECT, INSERT, UPDATE ON OBJECT::dbo.Users TO FortressSuccessionInternal;
GRANT UPDATE ON OBJECT::dbo.UserSessions TO FortressSuccessionInternal;
GO

CREATE OR ALTER PROCEDURE dbo.sp_ReplaceSuperUser
    @OutgoingUserId         INT,
    @CallerSessionTokenHash VARBINARY(32),
    @IncomingExistingUserId INT           = NULL,
    @IncomingFullName       NVARCHAR(100) = NULL,
    @IncomingEmail          NVARCHAR(254) = NULL,
    @NewSystemId            NVARCHAR(64),
    @NewPasswordHash        VARBINARY(64),
    @NewSalt                VARBINARY(32),
    @OutgoingStatus         NVARCHAR(25)  = N'Disabled',
    @MustChangePassword     BIT           = 0,
    @NewSuperUserId         INT           OUTPUT
WITH EXECUTE AS 'FortressSuccessionInternal'
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;

    DECLARE @CleanSystemId NVARCHAR(64) = UPPER(LTRIM(RTRIM(ISNULL(@NewSystemId, N''))));
    DECLARE @CleanOutgoingStatus NVARCHAR(25) = CASE WHEN @OutgoingStatus = N'Active' THEN N'Active' ELSE N'Disabled' END;

    IF LEN(@CleanSystemId) < 4 OR LEN(@CleanSystemId) > 64
        THROW 51010, 'New System ID must be between 4 and 64 characters.', 1;

    IF DATALENGTH(@NewPasswordHash) <> 64 OR DATALENGTH(@NewSalt) <> 32
        THROW 51010, 'Valid 64-byte PBKDF2 password hash and 32-byte salt are required.', 1;

    IF @OutgoingStatus NOT IN (N'Disabled', N'Active')
        THROW 51010, 'OutgoingStatus must be Disabled or Active.', 1;

    DECLARE @OwnTx BIT = CASE WHEN @@TRANCOUNT = 0 THEN 1 ELSE 0 END;
    SET TRANSACTION ISOLATION LEVEL SERIALIZABLE;
    IF @OwnTx = 1
        BEGIN TRANSACTION;
    ELSE
        SAVE TRANSACTION FortressReplaceSave;

    BEGIN TRY
        -- 1. Verify caller holds an active, non-revoked session belonging to the current active Super User
        IF @CallerSessionTokenHash IS NULL OR DATALENGTH(@CallerSessionTokenHash) <> 32
            OR NOT EXISTS (
                SELECT 1
                FROM dbo.UserSessions S WITH (UPDLOCK, HOLDLOCK)
                INNER JOIN dbo.Users U WITH (UPDLOCK, HOLDLOCK) ON S.UserId = U.UserId
                WHERE S.UserId = @OutgoingUserId
                  AND S.SessionTokenHash = @CallerSessionTokenHash
                  AND S.IsRevoked = 0
                  AND S.ExpiresAt > SYSUTCDATETIME()
                  AND U.IsSystemAccount = 1
                  AND U.RoleId = 1
                  AND U.Status = N'Active'
            )
        BEGIN
            THROW 51011, 'UNAUTHORIZED_SUCCESSION: Valid active Super User session token hash is required.', 1;
        END

        -- 2. Verify NewSystemId is unique
        IF EXISTS (SELECT 1 FROM dbo.Users WHERE UPPER(LTRIM(RTRIM(SystemId))) = @CleanSystemId)
            THROW 51012, 'System ID is already in use.', 1;

        -- 3. Validate incoming user target (promote existing OR create new individual account)
        IF @IncomingExistingUserId IS NOT NULL
        BEGIN
            IF @IncomingExistingUserId = @OutgoingUserId
                THROW 51013, 'Cannot replace Super User with the exact same account.', 1;

            IF NOT EXISTS (
                SELECT 1 FROM dbo.Users
                WHERE UserId = @IncomingExistingUserId
                  AND IsSystemAccount = 0
                  AND Status = N'Active'
            )
                THROW 51014, 'Selected existing user must be an active non-system account.', 1;
        END
        ELSE
        BEGIN
            DECLARE @TrimEmail NVARCHAR(254) = LTRIM(RTRIM(ISNULL(@IncomingEmail, N'')));
            DECLARE @NormEmail NVARCHAR(254) = UPPER(@TrimEmail);
            DECLARE @TrimName NVARCHAR(100) = LTRIM(RTRIM(ISNULL(@IncomingFullName, N'')));

            IF LEN(@TrimName) = 0 OR LEN(@TrimEmail) < 5 OR CHARINDEX(N'@', @TrimEmail) = 0
                THROW 51015, 'Valid Full Name and Email are required for new Super User account.', 1;

            IF EXISTS (SELECT 1 FROM dbo.Users WHERE EmailNormalized = @NormEmail)
                THROW 51016, 'DUPLICATE_EMAIL: An account with this email already exists.', 1;
        END

        -- 4. Revoke outgoing Super User privileges first (satisfies UX_Users_SingleSystemAccount)
        UPDATE dbo.Users
        SET IsSystemAccount = 0,
            SystemId        = NULL,
            RoleId          = 4,
            Status          = @CleanOutgoingStatus,
            UpdatedAt       = SYSUTCDATETIME()
        WHERE UserId = @OutgoingUserId
          AND IsSystemAccount = 1;

        -- 5. Promote existing user OR insert new individual Super User account
        IF @IncomingExistingUserId IS NOT NULL
        BEGIN
            UPDATE dbo.Users
            SET RoleId                = 1,
                IsSystemAccount       = 1,
                SystemId              = @CleanSystemId,
                PasswordHash          = @NewPasswordHash,
                Salt                  = @NewSalt,
                MustChangePassword    = @MustChangePassword,
                TempPasswordExpiresAt = NULL,
                ExpiryDate            = NULL,
                FailedLoginAttempts   = 0,
                LockoutExpiresAt      = NULL,
                LockoutReason         = NULL,
                LockedAt              = NULL,
                Status                = N'Active',
                ApprovedBy            = @OutgoingUserId,
                ApprovedAt            = SYSUTCDATETIME(),
                UpdatedAt             = SYSUTCDATETIME()
            WHERE UserId = @IncomingExistingUserId;

            SET @NewSuperUserId = @IncomingExistingUserId;
        END
        ELSE
        BEGIN
            INSERT INTO dbo.Users
            (
                FullName, Email, EmailNormalized, PasswordHash, Salt, RoleId, Status,
                ExpiryDate, ThreatScore, IsSystemAccount, SystemId, MustChangePassword,
                ApprovedBy, ApprovedAt, CreatedAt
            )
            VALUES
            (
                LTRIM(RTRIM(@IncomingFullName)), LTRIM(RTRIM(@IncomingEmail)), UPPER(LTRIM(RTRIM(@IncomingEmail))),
                @NewPasswordHash, @NewSalt, 1, N'Active',
                NULL, 0, 1, @CleanSystemId, @MustChangePassword,
                @OutgoingUserId, SYSUTCDATETIME(), SYSUTCDATETIME()
            );

            SET @NewSuperUserId = CAST(SCOPE_IDENTITY() AS INT);
        END

        -- 6. Revoke all active sessions belonging to outgoing and promoted incoming accounts
        UPDATE dbo.UserSessions
        SET IsRevoked = 1
        WHERE UserId IN (@OutgoingUserId, @NewSuperUserId)
          AND IsRevoked = 0;

        -- 7. Enforce single-active-Super-User invariant before returning
        IF (SELECT COUNT(*) FROM dbo.Users WHERE IsSystemAccount = 1 AND RoleId = 1 AND Status = N'Active' AND NULLIF(LTRIM(RTRIM(SystemId)), N'') IS NOT NULL) <> 1
            THROW 51017, 'INVARIANT_VIOLATION: System must retain exactly one active protected Super User.', 1;

        IF @OwnTx = 1
            COMMIT TRANSACTION;
    END TRY
    BEGIN CATCH
        IF @OwnTx = 1 AND @@TRANCOUNT > 0
            ROLLBACK TRANSACTION;
        ELSE IF @OwnTx = 0 AND @@TRANCOUNT > 0 AND XACT_STATE() = 1
            ROLLBACK TRANSACTION FortressReplaceSave;
        THROW;
    END CATCH
END;
GO

REVOKE EXECUTE ON OBJECT::dbo.sp_ReplaceSuperUser FROM PUBLIC;
IF DATABASE_PRINCIPAL_ID('FortressAppUser') IS NOT NULL
    DENY EXECUTE ON OBJECT::dbo.sp_ReplaceSuperUser TO FortressAppUser;
IF DATABASE_PRINCIPAL_ID('FortressSuccessionOperator') IS NOT NULL
    GRANT EXECUTE ON OBJECT::dbo.sp_ReplaceSuperUser TO FortressSuccessionOperator;
GO
