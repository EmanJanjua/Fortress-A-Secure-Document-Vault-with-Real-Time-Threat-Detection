-- ============================================================================
-- STORED PROCEDURES: Vaults, Files, and ShareLinks
-- MODULES: Module06_VaultManagement, Module07_FileManagement,
--          Module08_FileVersioning, Module09_SecureFileSharing
-- ============================================================================

USE FortressDB;
GO

-- 1. sp_CreateVault
CREATE OR ALTER PROCEDURE dbo.sp_CreateVault
    @Name           NVARCHAR(100),
    @Description    NVARCHAR(500),
    @Classification NVARCHAR(20),
    @OwnerId        INT,
    @NewVaultId     INT OUTPUT
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;

    BEGIN TRANSACTION;
    BEGIN TRY
        INSERT INTO dbo.Vaults (Name, Description, Classification, OwnerId, IsActive, CreatedAt)
        VALUES (@Name, @Description, @Classification, @OwnerId, 1, SYSUTCDATETIME());

        SET @NewVaultId = SCOPE_IDENTITY();

        -- Grant owner full permissions in VaultAccess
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

-- 2. sp_UploadFileMetadata
CREATE OR ALTER PROCEDURE dbo.sp_UploadFileMetadata
    @VaultId        INT,
    @FileName       NVARCHAR(255),
    @StoredFileName NVARCHAR(255),
    @StoredPath     NVARCHAR(500),
    @Extension      NVARCHAR(15),
    @ContentType    NVARCHAR(100),
    @SizeBytes      BIGINT,
    @UploadedBy     INT,
    @FileHash       VARBINARY(32),
    @NewFileId      INT OUTPUT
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

        -- Record initial Version 1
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

-- 3. sp_CreateShareLink
CREATE OR ALTER PROCEDURE dbo.sp_CreateShareLink
    @FileId          INT,
    @TokenHash       VARBINARY(32),
    @CreatedBy       INT,
    @DurationMinutes INT,
    @MaxViews        INT,
    @NewLinkId       INT OUTPUT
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
