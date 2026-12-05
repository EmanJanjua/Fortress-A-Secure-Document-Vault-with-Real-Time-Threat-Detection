-- ============================================================================
-- TABLE 06: dbo.VaultAccess
-- MODULE: Module05_AccessControl / Module06_VaultManagement
-- DESCRIPTION: Per-vault Access Control List (View, Download, Upload, Share).
-- ============================================================================

USE FortressDB;
GO

IF OBJECT_ID('dbo.VaultAccess', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.VaultAccess
    (
        VaultId     INT       NOT NULL,
        UserId      INT       NOT NULL,
        CanView     BIT       NOT NULL DEFAULT 0,
        CanDownload BIT       NOT NULL DEFAULT 0,
        CanUpload   BIT       NOT NULL DEFAULT 0,
        CanShare    BIT       NOT NULL DEFAULT 0,
        GrantedAt   DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME(),
        GrantedBy   INT       NOT NULL,
        ExpiresAt   DATETIME2 NULL,
        CONSTRAINT PK_VaultAccess PRIMARY KEY CLUSTERED (VaultId, UserId)
    );
    PRINT 'Table dbo.VaultAccess created.';
END
GO

IF NOT EXISTS (SELECT 1 FROM sys.foreign_keys WHERE name = 'FK_VaultAccess_Vaults')
    ALTER TABLE dbo.VaultAccess ADD CONSTRAINT FK_VaultAccess_Vaults
    FOREIGN KEY (VaultId) REFERENCES dbo.Vaults(VaultId) ON DELETE CASCADE;

IF NOT EXISTS (SELECT 1 FROM sys.foreign_keys WHERE name = 'FK_VaultAccess_Users')
    ALTER TABLE dbo.VaultAccess ADD CONSTRAINT FK_VaultAccess_Users
    FOREIGN KEY (UserId) REFERENCES dbo.Users(UserId);

IF NOT EXISTS (SELECT 1 FROM sys.foreign_keys WHERE name = 'FK_VaultAccess_GrantedBy')
    ALTER TABLE dbo.VaultAccess ADD CONSTRAINT FK_VaultAccess_GrantedBy
    FOREIGN KEY (GrantedBy) REFERENCES dbo.Users(UserId);
GO
