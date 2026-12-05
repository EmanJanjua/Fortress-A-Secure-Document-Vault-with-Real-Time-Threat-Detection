-- ============================================================================
-- TABLE 09: dbo.ShareLinks
-- MODULE: Module09_SecureFileSharing
-- DESCRIPTION: Time-limited and view-limited temporary document share links.
-- ============================================================================

USE FortressDB;
GO

IF OBJECT_ID('dbo.ShareLinks', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.ShareLinks
    (
        LinkId        INT IDENTITY(1,1) NOT NULL,
        FileId        INT               NOT NULL,
        TokenHash     VARBINARY(32)     NOT NULL,
        CreatedBy     INT               NOT NULL,
        CreatedAt     DATETIME2         NOT NULL DEFAULT SYSUTCDATETIME(),
        ExpiresAt     DATETIME2         NOT NULL,
        MaxViews      INT               NOT NULL,
        ViewsUsed     INT               NOT NULL DEFAULT 0,
        AllowDownload BIT               NOT NULL DEFAULT 1,
        RequiresOtp   BIT               NOT NULL DEFAULT 1,
        IsRevoked     BIT               NOT NULL DEFAULT 0,
        CONSTRAINT PK_ShareLinks           PRIMARY KEY CLUSTERED (LinkId),
        CONSTRAINT UQ_ShareLinks_TokenHash UNIQUE (TokenHash)
    );
    PRINT 'Table dbo.ShareLinks created.';
END
GO

IF NOT EXISTS (SELECT 1 FROM sys.foreign_keys WHERE name = 'FK_ShareLinks_Files')
    ALTER TABLE dbo.ShareLinks ADD CONSTRAINT FK_ShareLinks_Files
    FOREIGN KEY (FileId) REFERENCES dbo.Files(FileId);

IF NOT EXISTS (SELECT 1 FROM sys.foreign_keys WHERE name = 'FK_ShareLinks_CreatedBy')
    ALTER TABLE dbo.ShareLinks ADD CONSTRAINT FK_ShareLinks_CreatedBy
    FOREIGN KEY (CreatedBy) REFERENCES dbo.Users(UserId);

IF NOT EXISTS (SELECT 1 FROM sys.check_constraints WHERE name = 'CK_ShareLinks_MaxViews')
    ALTER TABLE dbo.ShareLinks ADD CONSTRAINT CK_ShareLinks_MaxViews
    CHECK (MaxViews > 0);

IF NOT EXISTS (SELECT 1 FROM sys.check_constraints WHERE name = 'CK_ShareLinks_ViewsUsed')
    ALTER TABLE dbo.ShareLinks ADD CONSTRAINT CK_ShareLinks_ViewsUsed
    CHECK (ViewsUsed >= 0 AND ViewsUsed <= MaxViews);

IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_ShareLinks_Expiry' AND object_id = OBJECT_ID('dbo.ShareLinks'))
    CREATE NONCLUSTERED INDEX IX_ShareLinks_Expiry
    ON dbo.ShareLinks(ExpiresAt, IsRevoked)
    INCLUDE (FileId, TokenHash, MaxViews, ViewsUsed);
GO
