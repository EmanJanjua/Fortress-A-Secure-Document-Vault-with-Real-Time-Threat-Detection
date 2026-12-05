-- ============================================================================
-- TABLE 15: dbo.UserSessions
-- MODULE: Module02_Authentication / Module05_AccessControl
-- DESCRIPTION: Active authentication sessions plus 10-minute session+vault
--              scoped TopSecret step-up elevation tokens.
-- ============================================================================

USE FortressDB;
GO

IF OBJECT_ID('dbo.UserSessions', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.UserSessions
    (
        SessionId               UNIQUEIDENTIFIER NOT NULL DEFAULT NEWID(),
        UserId                  INT              NOT NULL,
        SessionTokenHash        VARBINARY(32)    NOT NULL,
        DeviceName              NVARCHAR(150)    NULL,
        CreatedAt               DATETIME2        NOT NULL DEFAULT SYSUTCDATETIME(),
        ExpiresAt               DATETIME2        NOT NULL,
        LastActivityAt          DATETIME2        NULL,
        TopSecretVaultId        INT              NULL,
        TopSecretTokenExpiresAt DATETIME2        NULL,
        IsRevoked               BIT              NOT NULL DEFAULT 0,
        CONSTRAINT PK_UserSessions                  PRIMARY KEY CLUSTERED (SessionId),
        CONSTRAINT UQ_UserSessions_SessionTokenHash UNIQUE (SessionTokenHash)
    );
    PRINT 'Table dbo.UserSessions created.';
END
GO

IF NOT EXISTS (SELECT 1 FROM sys.foreign_keys WHERE name = 'FK_UserSessions_Users')
    ALTER TABLE dbo.UserSessions ADD CONSTRAINT FK_UserSessions_Users
    FOREIGN KEY (UserId) REFERENCES dbo.Users(UserId);

IF NOT EXISTS (SELECT 1 FROM sys.foreign_keys WHERE name = 'FK_UserSessions_TopSecretVault')
    ALTER TABLE dbo.UserSessions ADD CONSTRAINT FK_UserSessions_TopSecretVault
    FOREIGN KEY (TopSecretVaultId) REFERENCES dbo.Vaults(VaultId);

IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_UserSessions_User' AND object_id = OBJECT_ID('dbo.UserSessions'))
    CREATE NONCLUSTERED INDEX IX_UserSessions_User
    ON dbo.UserSessions(UserId, IsRevoked)
    INCLUDE (SessionTokenHash, ExpiresAt, DeviceName);
GO
