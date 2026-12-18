-- ============================================================================
-- TABLE 03: dbo.Users
-- MODULE: Module01_UserRoleManagement
-- DESCRIPTION: Core user accounts table with PBKDF2 hash/salt, role FK, status,
--              login cooldown fields, threat score, and Super User flag.
-- ============================================================================

USE FortressDB;
GO

IF OBJECT_ID('dbo.Users', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.Users
    (
        UserId              INT IDENTITY(1,1) NOT NULL,
        FullName            NVARCHAR(100)     NOT NULL,
        Email               NVARCHAR(254)     NOT NULL,
        EmailNormalized     NVARCHAR(254)     NOT NULL,
        PasswordHash        VARBINARY(64)     NOT NULL,
        Salt                VARBINARY(32)     NOT NULL,
        RoleId              INT               NOT NULL,
        Status              NVARCHAR(25)      NOT NULL DEFAULT 'PendingVerification',
        ExpiryDate          DATETIME2         NULL,
        ThreatScore         INT               NOT NULL DEFAULT 0,
        FailedLoginAttempts TINYINT           NOT NULL DEFAULT 0,
        LockoutExpiresAt    DATETIME2         NULL,
        LockoutReason       NVARCHAR(255)     NULL,
        LockedAt            DATETIME2         NULL,
        IsSystemAccount     BIT               NOT NULL DEFAULT 0,
        SystemId            NVARCHAR(64)      NULL,
        MustChangePassword  BIT               NOT NULL DEFAULT 0,
        ApprovedBy            INT               NULL,
        ApprovedAt            DATETIME2         NULL,
        RejectedReason        NVARCHAR(255)     NULL,
        SetupTokenHash        VARBINARY(32)     NULL,
        SetupTokenExpiresAt   DATETIME2         NULL,
        TempPasswordExpiresAt DATETIME2         NULL,
        CreatedAt             DATETIME2         NOT NULL DEFAULT SYSUTCDATETIME(),
        UpdatedAt           DATETIME2         NULL,
        LastLoginAt         DATETIME2         NULL,
        CONSTRAINT PK_Users                 PRIMARY KEY CLUSTERED (UserId),
        CONSTRAINT UQ_Users_Email           UNIQUE (Email),
        CONSTRAINT UQ_Users_EmailNormalized UNIQUE (EmailNormalized)
    );
    PRINT 'Table dbo.Users created.';
END
GO

SET ANSI_NULLS ON;
SET QUOTED_IDENTIFIER ON;

IF NOT EXISTS (SELECT 1 FROM sys.foreign_keys WHERE name = 'FK_Users_Roles')
    ALTER TABLE dbo.Users ADD CONSTRAINT FK_Users_Roles
    FOREIGN KEY (RoleId) REFERENCES dbo.Roles(RoleId);

IF NOT EXISTS (SELECT 1 FROM sys.check_constraints WHERE name = 'CK_Users_ThreatScore')
    ALTER TABLE dbo.Users ADD CONSTRAINT CK_Users_ThreatScore
    CHECK (ThreatScore BETWEEN 0 AND 100);

IF NOT EXISTS (SELECT 1 FROM sys.check_constraints WHERE name = 'CK_Users_Status')
    ALTER TABLE dbo.Users ADD CONSTRAINT CK_Users_Status
    CHECK (Status IN ('PendingVerification', 'PendingApproval', 'ApprovedPendingPassword', 'Rejected', 'Active', 'Locked', 'Frozen', 'Expired', 'Disabled'));

IF NOT EXISTS (SELECT 1 FROM sys.check_constraints WHERE name = 'CK_Users_ActiveRequiresPassword')
    ALTER TABLE dbo.Users ADD CONSTRAINT CK_Users_ActiveRequiresPassword
    CHECK (
        Status IN ('PendingVerification', 'PendingApproval', 'ApprovedPendingPassword', 'Rejected', 'Disabled')
        OR (DATALENGTH(PasswordHash) = 64 AND DATALENGTH(Salt) = 32)
    );

IF NOT EXISTS (SELECT 1 FROM sys.foreign_keys WHERE name = 'FK_Users_ApprovedBy')
    ALTER TABLE dbo.Users ADD CONSTRAINT FK_Users_ApprovedBy
    FOREIGN KEY (ApprovedBy) REFERENCES dbo.Users(UserId);

IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'UX_Users_SystemId' AND object_id = OBJECT_ID('dbo.Users'))
    CREATE UNIQUE NONCLUSTERED INDEX UX_Users_SystemId
    ON dbo.Users(SystemId)
    WHERE SystemId IS NOT NULL;

IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'UX_Users_SingleSystemAccount' AND object_id = OBJECT_ID('dbo.Users'))
    CREATE UNIQUE NONCLUSTERED INDEX UX_Users_SingleSystemAccount
    ON dbo.Users(IsSystemAccount)
    WHERE IsSystemAccount = 1;

IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_Users_EmailNormalized' AND object_id = OBJECT_ID('dbo.Users'))
    CREATE NONCLUSTERED INDEX IX_Users_EmailNormalized
    ON dbo.Users(EmailNormalized)
    INCLUDE (UserId, PasswordHash, Salt, RoleId, Status, ThreatScore, IsSystemAccount);
GO
