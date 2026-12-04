-- ============================================================================
-- SCRIPT 04: CreateProcedures.sql
-- PROJECT: Fortress - Secure Document Vault with Threat Detection
-- DESCRIPTION: Stored procedures for core transactions and operations.
-- ============================================================================

USE FortressDB;
GO

-- ----------------------------------------------------------------------------
-- 1. sp_RegisterUser
-- ----------------------------------------------------------------------------
CREATE OR ALTER PROCEDURE dbo.sp_RegisterUser
    @FullName NVARCHAR(100),
    @Email NVARCHAR(254),
    @PasswordHash VARBINARY(64),
    @Salt VARBINARY(32),
    @RoleId INT,
    @NewUserId INT OUTPUT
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

        -- Record initial registration in AuditLog placeholder (handled by C# audit logger or default)
        COMMIT TRANSACTION;
    END TRY
    BEGIN CATCH
        IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION;
        THROW;
    END CATCH
END;
GO

-- ----------------------------------------------------------------------------
-- 2. sp_VerifyOtp
-- ----------------------------------------------------------------------------
CREATE OR ALTER PROCEDURE dbo.sp_VerifyOtp
    @UserId INT,
    @Purpose NVARCHAR(30),
    @ProvidedCodeHash VARBINARY(32),
    @IsValid BIT OUTPUT,
    @FailureReason NVARCHAR(100) OUTPUT
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;

    SET @IsValid = 0;
    SET @FailureReason = NULL;

    DECLARE @OtpId INT;
    DECLARE @CodeHash VARBINARY(32);
    DECLARE @ExpiresAt DATETIME2;
    DECLARE @Attempts INT;
    DECLARE @IsUsed BIT;

    SELECT TOP 1
        @OtpId = OtpId,
        @CodeHash = CodeHash,
        @ExpiresAt = ExpiresAt,
        @Attempts = Attempts,
        @IsUsed = IsUsed
    FROM dbo.OtpCodes
    WHERE UserId = @UserId AND Purpose = @Purpose AND IsUsed = 0
    ORDER BY CreatedAt DESC;

    IF @OtpId IS NULL
    BEGIN
        SET @FailureReason = 'No active OTP found for this operation.';
        RETURN;
    END

    IF @ExpiresAt < SYSUTCDATETIME()
    BEGIN
        SET @FailureReason = 'OTP has expired.';
        RETURN;
    END

    IF @Attempts >= 3
    BEGIN
        SET @FailureReason = 'Maximum OTP verification attempts exceeded.';
        RETURN;
    END

    IF @CodeHash = @ProvidedCodeHash
    BEGIN
        BEGIN TRANSACTION;
        UPDATE dbo.OtpCodes
        SET IsUsed = 1
        WHERE OtpId = @OtpId;

        -- If this was a registration verification, activate the account
        IF @Purpose = 'REGISTER'
        BEGIN
            UPDATE dbo.Users
            SET Status = 'Active', UpdatedAt = SYSUTCDATETIME()
            WHERE UserId = @UserId AND Status = 'PendingVerification';
        END

        COMMIT TRANSACTION;
        SET @IsValid = 1;
    END
    ELSE
    BEGIN
        UPDATE dbo.OtpCodes
        SET Attempts = Attempts + 1
        WHERE OtpId = @OtpId;

        SET @FailureReason = 'Incorrect OTP code.';
    END
END;
GO

-- ----------------------------------------------------------------------------
-- 3. sp_LockUser
-- ----------------------------------------------------------------------------
CREATE OR ALTER PROCEDURE dbo.sp_LockUser
    @TargetUserId INT,
    @PerformedBy INT,
    @Reason NVARCHAR(250)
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

-- ----------------------------------------------------------------------------
-- 4. sp_UnlockUser
-- ----------------------------------------------------------------------------
CREATE OR ALTER PROCEDURE dbo.sp_UnlockUser
    @TargetUserId INT,
    @PerformedBy INT,
    @ResetThreatScore BIT = 1
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;

    BEGIN TRANSACTION;
    BEGIN TRY
        UPDATE dbo.Users
        SET Status = 'Active',
            ThreatScore = CASE WHEN @ResetThreatScore = 1 THEN 0 ELSE ThreatScore END,
            UpdatedAt = SYSUTCDATETIME()
        WHERE UserId = @TargetUserId;

        COMMIT TRANSACTION;
    END TRY
    BEGIN CATCH
        IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION;
        THROW;
    END CATCH
END;
GO

-- ----------------------------------------------------------------------------
-- 5. sp_CreateVault
-- ----------------------------------------------------------------------------
CREATE OR ALTER PROCEDURE dbo.sp_CreateVault
    @Name NVARCHAR(100),
    @Description NVARCHAR(500),
    @Classification NVARCHAR(20),
    @OwnerId INT,
    @NewVaultId INT OUTPUT
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;

    BEGIN TRANSACTION;
    BEGIN TRY
        INSERT INTO dbo.Vaults (Name, Description, Classification, OwnerId, IsActive, CreatedAt)
        VALUES (@Name, @Description, @Classification, @OwnerId, 1, SYSUTCDATETIME());

        SET @NewVaultId = SCOPE_IDENTITY();

        -- Automatically grant vault owner all permissions in VaultAccess
        INSERT INTO dbo.VaultAccess
        (
            VaultId, UserId, CanView, CanDownload, CanUpload, CanShare, GrantedAt, GrantedBy
        )
        VALUES
        (
            @NewVaultId, @OwnerId, 1, 1, 1, 1, SYSUTCDATETIME(), @OwnerId
        );

        COMMIT TRANSACTION;
    END TRY
    BEGIN CATCH
        IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION;
        THROW;
    END CATCH
END;
GO

-- ----------------------------------------------------------------------------
-- 6. sp_UploadFileMetadata
-- ----------------------------------------------------------------------------
CREATE OR ALTER PROCEDURE dbo.sp_UploadFileMetadata
    @VaultId INT,
    @FileName NVARCHAR(255),
    @StoredFileName NVARCHAR(255),
    @StoredPath NVARCHAR(500),
    @Extension NVARCHAR(15),
    @ContentType NVARCHAR(100),
    @SizeBytes BIGINT,
    @UploadedBy INT,
    @FileHash VARBINARY(32),
    @NewFileId INT OUTPUT
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;

    BEGIN TRANSACTION;
    BEGIN TRY
        INSERT INTO dbo.Files
        (
            VaultId, FileName, StoredFileName, StoredPath, Extension,
            ContentType, SizeBytes, UploadedBy, UploadedAt, FileHash, Status
        )
        VALUES
        (
            @VaultId, @FileName, @StoredFileName, @StoredPath, @Extension,
            @ContentType, @SizeBytes, @UploadedBy, SYSUTCDATETIME(), @FileHash, 'Active'
        );

        SET @NewFileId = SCOPE_IDENTITY();

        -- Also record initial version
        INSERT INTO dbo.FileVersions
        (
            FileId, VersionNumber, StoredPath, FileHash, SizeBytes, UploadedBy, UploadedAt
        )
        VALUES
        (
            @NewFileId, 1, @StoredPath, @FileHash, @SizeBytes, @UploadedBy, SYSUTCDATETIME()
        );

        COMMIT TRANSACTION;
    END TRY
    BEGIN CATCH
        IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION;
        THROW;
    END CATCH
END;
GO

-- ----------------------------------------------------------------------------
-- 7. sp_CreateShareLink
-- ----------------------------------------------------------------------------
CREATE OR ALTER PROCEDURE dbo.sp_CreateShareLink
    @FileId INT,
    @TokenHash VARBINARY(32),
    @CreatedBy INT,
    @DurationMinutes INT,
    @MaxViews INT,
    @NewLinkId INT OUTPUT
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;

    DECLARE @ExpiresAt DATETIME2 = DATEADD(MINUTE, @DurationMinutes, SYSUTCDATETIME());

    BEGIN TRANSACTION;
    BEGIN TRY
        INSERT INTO dbo.ShareLinks
        (
            FileId, TokenHash, CreatedBy, CreatedAt, ExpiresAt, MaxViews, ViewsUsed, IsRevoked
        )
        VALUES
        (
            @FileId, @TokenHash, @CreatedBy, SYSUTCDATETIME(), @ExpiresAt, @MaxViews, 0, 0
        );

        SET @NewLinkId = SCOPE_IDENTITY();
        COMMIT TRANSACTION;
    END TRY
    BEGIN CATCH
        IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION;
        THROW;
    END CATCH
END;
GO

-- ----------------------------------------------------------------------------
-- 8. sp_RecalculateThreat
-- ----------------------------------------------------------------------------
CREATE OR ALTER PROCEDURE dbo.sp_RecalculateThreat
    @UserId INT,
    @NewThreatScore INT OUTPUT
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @CurrentScore INT;
    SELECT @CurrentScore = ThreatScore FROM dbo.Users WHERE UserId = @UserId;

    -- Score is capped between 0 and 100
    IF @CurrentScore > 100 SET @CurrentScore = 100;
    IF @CurrentScore < 0 SET @CurrentScore = 0;

    SET @NewThreatScore = @CurrentScore;

    -- If score reaches or exceeds critical threshold (70), trigger lock
    IF @CurrentScore >= 70
    BEGIN
        IF NOT EXISTS (SELECT 1 FROM dbo.Users WHERE UserId = @UserId AND IsSystemAccount = 1)
        BEGIN
            UPDATE dbo.Users
            SET Status = 'Locked', UpdatedAt = SYSUTCDATETIME()
            WHERE UserId = @UserId AND Status <> 'Locked';
        END
    END
END;
GO

-- ----------------------------------------------------------------------------
-- 9. sp_GetUserPermissions
-- ----------------------------------------------------------------------------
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
    INNER JOIN dbo.Roles R ON U.RoleId = R.RoleId
    INNER JOIN dbo.RolePermissions RP ON R.RoleId = RP.RoleId
    INNER JOIN dbo.Permissions P ON RP.PermissionId = P.PermissionId
    WHERE U.UserId = @UserId;
END;
GO

-- ----------------------------------------------------------------------------
-- 10. sp_DecayThreatScores
-- ----------------------------------------------------------------------------
CREATE OR ALTER PROCEDURE dbo.sp_DecayThreatScores
    @DecayPoints INT = 5,
    @CleanIntervalMinutes INT = 60,
    @DecayedCount INT OUTPUT
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @ThresholdTime DATETIME2 = DATEADD(MINUTE, -@CleanIntervalMinutes, SYSUTCDATETIME());

    UPDATE U
    SET U.ThreatScore = CASE 
                            WHEN U.ThreatScore - @DecayPoints < 0 THEN 0 
                            ELSE U.ThreatScore - @DecayPoints 
                        END,
        U.UpdatedAt = SYSUTCDATETIME()
    FROM dbo.Users U
    WHERE U.ThreatScore > 0
      AND U.Status <> 'Locked'
      AND U.IsSystemAccount = 0
      AND NOT EXISTS (
          SELECT 1 
          FROM dbo.ThreatEvents TE 
          WHERE TE.UserId = U.UserId 
            AND TE.CreatedAt >= @ThresholdTime
      );

    SET @DecayedCount = @@ROWCOUNT;
END;
GO

PRINT 'All stored procedures created successfully.';
GO
