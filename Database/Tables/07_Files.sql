-- ============================================================================
-- TABLE 07: dbo.Files
-- MODULE: Module07_FileManagement
-- DESCRIPTION: Document metadata records linked to Vaults and uploaders.
-- ============================================================================

USE FortressDB;
GO

IF OBJECT_ID('dbo.Files', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.Files
    (
        FileId         INT IDENTITY(1,1) NOT NULL,
        VaultId        INT               NOT NULL,
        FileName       NVARCHAR(255)     NOT NULL,
        StoredFileName NVARCHAR(255)     NOT NULL,
        StoredPath     NVARCHAR(500)     NOT NULL,
        Extension      NVARCHAR(15)      NOT NULL,
        ContentType    NVARCHAR(100)     NULL,
        SizeBytes      BIGINT            NOT NULL,
        UploadedBy     INT               NOT NULL,
        UploadedAt     DATETIME2         NOT NULL DEFAULT SYSUTCDATETIME(),
        FileHash       VARBINARY(32)     NOT NULL,
        Status         NVARCHAR(20)      NOT NULL DEFAULT 'Active',
        CONSTRAINT PK_Files PRIMARY KEY CLUSTERED (FileId)
    );
    PRINT 'Table dbo.Files created.';
END
GO

IF NOT EXISTS (SELECT 1 FROM sys.foreign_keys WHERE name = 'FK_Files_Vaults')
    ALTER TABLE dbo.Files ADD CONSTRAINT FK_Files_Vaults
    FOREIGN KEY (VaultId) REFERENCES dbo.Vaults(VaultId);

IF NOT EXISTS (SELECT 1 FROM sys.foreign_keys WHERE name = 'FK_Files_UploadedBy')
    ALTER TABLE dbo.Files ADD CONSTRAINT FK_Files_UploadedBy
    FOREIGN KEY (UploadedBy) REFERENCES dbo.Users(UserId);

IF NOT EXISTS (SELECT 1 FROM sys.check_constraints WHERE name = 'CK_Files_SizeBytes')
    ALTER TABLE dbo.Files ADD CONSTRAINT CK_Files_SizeBytes
    CHECK (SizeBytes > 0);

IF NOT EXISTS (SELECT 1 FROM sys.check_constraints WHERE name = 'CK_Files_Status')
    ALTER TABLE dbo.Files ADD CONSTRAINT CK_Files_Status
    CHECK (Status IN ('Active', 'Quarantined', 'Deleted'));

IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_Files_VaultId' AND object_id = OBJECT_ID('dbo.Files'))
    CREATE NONCLUSTERED INDEX IX_Files_VaultId
    ON dbo.Files(VaultId, Status)
    INCLUDE (FileName, StoredFileName, StoredPath, Extension, SizeBytes, UploadedBy, UploadedAt, FileHash);
GO
