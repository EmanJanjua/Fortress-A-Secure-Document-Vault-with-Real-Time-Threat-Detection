-- ============================================================================
-- TABLE 08: dbo.FileVersions
-- MODULE: Module08_FileVersioning
-- DESCRIPTION: Immutable version history records for uploaded files.
-- ============================================================================

USE FortressDB;
GO

IF OBJECT_ID('dbo.FileVersions', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.FileVersions
    (
        VersionId     INT IDENTITY(1,1) NOT NULL,
        FileId        INT               NOT NULL,
        VersionNumber INT               NOT NULL,
        StoredPath    NVARCHAR(500)     NOT NULL,
        FileHash      VARBINARY(32)     NOT NULL,
        SizeBytes     BIGINT            NOT NULL,
        UploadedBy    INT               NOT NULL,
        UploadedAt    DATETIME2         NOT NULL DEFAULT SYSUTCDATETIME(),
        CONSTRAINT PK_FileVersions              PRIMARY KEY CLUSTERED (VersionId),
        CONSTRAINT UQ_FileVersions_File_Version UNIQUE (FileId, VersionNumber)
    );
    PRINT 'Table dbo.FileVersions created.';
END
GO

IF NOT EXISTS (SELECT 1 FROM sys.foreign_keys WHERE name = 'FK_FileVersions_Files')
    ALTER TABLE dbo.FileVersions ADD CONSTRAINT FK_FileVersions_Files
    FOREIGN KEY (FileId) REFERENCES dbo.Files(FileId) ON DELETE CASCADE;

IF NOT EXISTS (SELECT 1 FROM sys.foreign_keys WHERE name = 'FK_FileVersions_UploadedBy')
    ALTER TABLE dbo.FileVersions ADD CONSTRAINT FK_FileVersions_UploadedBy
    FOREIGN KEY (UploadedBy) REFERENCES dbo.Users(UserId);

IF NOT EXISTS (SELECT 1 FROM sys.check_constraints WHERE name = 'CK_FileVersions_VersionNumber')
    ALTER TABLE dbo.FileVersions ADD CONSTRAINT CK_FileVersions_VersionNumber
    CHECK (VersionNumber > 0);

IF NOT EXISTS (SELECT 1 FROM sys.check_constraints WHERE name = 'CK_FileVersions_SizeBytes')
    ALTER TABLE dbo.FileVersions ADD CONSTRAINT CK_FileVersions_SizeBytes
    CHECK (SizeBytes > 0);
GO
