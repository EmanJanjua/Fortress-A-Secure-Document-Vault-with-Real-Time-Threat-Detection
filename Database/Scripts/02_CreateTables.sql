-- ============================================================================
-- SCRIPT 02: CreateTables.sql
-- PROJECT: Fortress - Secure Document Vault with Threat Detection
-- DESCRIPTION: Creates all 18 tables for the FortressDB relational model.
-- ============================================================================

USE FortressDB;
GO

-- 1. Roles Table
IF OBJECT_ID('dbo.Roles', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.Roles
    (
        RoleId INT IDENTITY(1,1) NOT NULL,
        RoleName NVARCHAR(50) NOT NULL,
        Description NVARCHAR(250) NULL,
        CreatedAt DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME(),
        CONSTRAINT PK_Roles PRIMARY KEY CLUSTERED (RoleId),
        CONSTRAINT UQ_Roles_RoleName UNIQUE (RoleName)
    );
    PRINT 'Table Roles created.';
END
GO

-- 2. Users Table
IF OBJECT_ID('dbo.Users', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.Users
    (
        UserId INT IDENTITY(1,1) NOT NULL,
        FullName NVARCHAR(100) NOT NULL,
        Email NVARCHAR(254) NOT NULL,
        EmailNormalized NVARCHAR(254) NOT NULL,
        PasswordHash VARBINARY(64) NOT NULL,
        Salt VARBINARY(32) NOT NULL,
        RoleId INT NOT NULL,
        Status NVARCHAR(25) NOT NULL DEFAULT 'PendingVerification',
        ExpiryDate DATETIME2 NULL,
        ThreatScore INT NOT NULL DEFAULT 0,
        FailedLoginAttempts TINYINT NOT NULL DEFAULT 0,
        LockoutExpiresAt DATETIME2 NULL,
        LockoutReason NVARCHAR(255) NULL,
        LockedAt DATETIME2 NULL,
        IsSystemAccount BIT NOT NULL DEFAULT 0,
        CreatedAt DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME(),
        UpdatedAt DATETIME2 NULL,
        LastLoginAt DATETIME2 NULL,
        CONSTRAINT PK_Users PRIMARY KEY CLUSTERED (UserId),
        CONSTRAINT UQ_Users_Email UNIQUE (Email),
        CONSTRAINT UQ_Users_EmailNormalized UNIQUE (EmailNormalized)
    );
    PRINT 'Table Users created.';
END
GO

-- 3. Permissions Table
IF OBJECT_ID('dbo.Permissions', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.Permissions
    (
        PermissionId INT IDENTITY(1,1) NOT NULL,
        Code NVARCHAR(60) NOT NULL,
        Description NVARCHAR(250) NULL,
        CONSTRAINT PK_Permissions PRIMARY KEY CLUSTERED (PermissionId),
        CONSTRAINT UQ_Permissions_Code UNIQUE (Code)
    );
    PRINT 'Table Permissions created.';
END
GO

-- 4. RolePermissions Table (Many-to-Many junction)
IF OBJECT_ID('dbo.RolePermissions', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.RolePermissions
    (
        RoleId INT NOT NULL,
        PermissionId INT NOT NULL,
        GrantedAt DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME(),
        CONSTRAINT PK_RolePermissions PRIMARY KEY CLUSTERED (RoleId, PermissionId)
    );
    PRINT 'Table RolePermissions created.';
END
GO

-- 5. Vaults Table
IF OBJECT_ID('dbo.Vaults', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.Vaults
    (
        VaultId INT IDENTITY(1,1) NOT NULL,
        Name NVARCHAR(100) NOT NULL,
        Description NVARCHAR(500) NULL,
        Classification NVARCHAR(20) NOT NULL,
        OwnerId INT NOT NULL,
        IsActive BIT NOT NULL DEFAULT 1,
        CreatedAt DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME(),
        UpdatedAt DATETIME2 NULL,
        CONSTRAINT PK_Vaults PRIMARY KEY CLUSTERED (VaultId)
    );
    PRINT 'Table Vaults created.';
END
GO

-- 6. VaultAccess Table (Resource-based per-vault permissions)
IF OBJECT_ID('dbo.VaultAccess', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.VaultAccess
    (
        VaultId INT NOT NULL,
        UserId INT NOT NULL,
        CanView BIT NOT NULL DEFAULT 0,
        CanDownload BIT NOT NULL DEFAULT 0,
        CanUpload BIT NOT NULL DEFAULT 0,
        CanShare BIT NOT NULL DEFAULT 0,
        GrantedAt DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME(),
        GrantedBy INT NOT NULL,
        ExpiresAt DATETIME2 NULL,
        CONSTRAINT PK_VaultAccess PRIMARY KEY CLUSTERED (VaultId, UserId)
    );
    PRINT 'Table VaultAccess created.';
END
GO

-- 7. Files Table (Document Metadata)
IF OBJECT_ID('dbo.Files', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.Files
    (
        FileId INT IDENTITY(1,1) NOT NULL,
        VaultId INT NOT NULL,
        FileName NVARCHAR(255) NOT NULL,
        StoredFileName NVARCHAR(255) NOT NULL,
        StoredPath NVARCHAR(500) NOT NULL,
        Extension NVARCHAR(15) NOT NULL,
        ContentType NVARCHAR(100) NULL,
        SizeBytes BIGINT NOT NULL,
        UploadedBy INT NOT NULL,
        UploadedAt DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME(),
        FileHash VARBINARY(32) NOT NULL,
        Status NVARCHAR(20) NOT NULL DEFAULT 'Active',
        CONSTRAINT PK_Files PRIMARY KEY CLUSTERED (FileId)
    );
    PRINT 'Table Files created.';
END
GO

-- 8. FileVersions Table
IF OBJECT_ID('dbo.FileVersions', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.FileVersions
    (
        VersionId INT IDENTITY(1,1) NOT NULL,
        FileId INT NOT NULL,
        VersionNumber INT NOT NULL,
        StoredPath NVARCHAR(500) NOT NULL,
        FileHash VARBINARY(32) NOT NULL,
        SizeBytes BIGINT NOT NULL,
        UploadedBy INT NOT NULL,
        UploadedAt DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME(),
        CONSTRAINT PK_FileVersions PRIMARY KEY CLUSTERED (VersionId),
        CONSTRAINT UQ_FileVersions_File_Version UNIQUE (FileId, VersionNumber)
    );
    PRINT 'Table FileVersions created.';
END
GO

-- 9. ShareLinks Table (Time-limited & view-limited links)
IF OBJECT_ID('dbo.ShareLinks', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.ShareLinks
    (
        LinkId INT IDENTITY(1,1) NOT NULL,
        FileId INT NOT NULL,
        TokenHash VARBINARY(32) NOT NULL,
        CreatedBy INT NOT NULL,
        CreatedAt DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME(),
        ExpiresAt DATETIME2 NOT NULL,
        MaxViews INT NOT NULL,
        ViewsUsed INT NOT NULL DEFAULT 0,
        AllowDownload BIT NOT NULL DEFAULT 1,
        RequiresOtp BIT NOT NULL DEFAULT 1,
        IsRevoked BIT NOT NULL DEFAULT 0,
        CONSTRAINT PK_ShareLinks PRIMARY KEY CLUSTERED (LinkId),
        CONSTRAINT UQ_ShareLinks_TokenHash UNIQUE (TokenHash)
    );
    PRINT 'Table ShareLinks created.';
END
GO

-- 10. GuestInvitations Table
IF OBJECT_ID('dbo.GuestInvitations', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.GuestInvitations
    (
        InvitationId INT IDENTITY(1,1) NOT NULL,
        LinkId INT NOT NULL,
        GuestEmail NVARCHAR(254) NOT NULL,
        GuestUserId INT NULL,
        InvitedAt DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME(),
        AcceptedAt DATETIME2 NULL,
        Status NVARCHAR(20) NOT NULL DEFAULT 'Pending',
        CONSTRAINT PK_GuestInvitations PRIMARY KEY CLUSTERED (InvitationId)
    );
    PRINT 'Table GuestInvitations created.';
END
GO

-- 11. OtpCodes Table
IF OBJECT_ID('dbo.OtpCodes', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.OtpCodes
    (
        OtpId INT IDENTITY(1,1) NOT NULL,
        UserId INT NOT NULL,
        CodeHash VARBINARY(32) NOT NULL,
        Salt VARBINARY(32) NOT NULL,
        Purpose NVARCHAR(30) NOT NULL,
        ExpiresAt DATETIME2 NOT NULL,
        Attempts INT NOT NULL DEFAULT 0,
        ResendCount INT NOT NULL DEFAULT 0,
        LastSentAt DATETIME2 NOT NULL,
        IsUsed BIT NOT NULL DEFAULT 0,
        CreatedAt DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME(),
        CONSTRAINT PK_OtpCodes PRIMARY KEY CLUSTERED (OtpId)
    );
    PRINT 'Table OtpCodes created.';
END
GO

-- 12. LoginAttempts Table
IF OBJECT_ID('dbo.LoginAttempts', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.LoginAttempts
    (
        AttemptId INT IDENTITY(1,1) NOT NULL,
        UserId INT NULL,
        Email NVARCHAR(254) NOT NULL,
        Success BIT NOT NULL,
        Timestamp DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME(),
        DeviceName NVARCHAR(150) NULL,
        IpAddress NVARCHAR(45) NULL,
        CONSTRAINT PK_LoginAttempts PRIMARY KEY CLUSTERED (AttemptId)
    );
    PRINT 'Table LoginAttempts created.';
END
GO

-- 13. ThreatRules Table
IF OBJECT_ID('dbo.ThreatRules', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.ThreatRules
    (
        EventType NVARCHAR(60) NOT NULL,
        Points INT NOT NULL,
        IsEnabled BIT NOT NULL DEFAULT 1,
        Description NVARCHAR(250) NULL,
        UpdatedAt DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME(),
        CONSTRAINT PK_ThreatRules PRIMARY KEY CLUSTERED (EventType)
    );
    PRINT 'Table ThreatRules created.';
END
GO

-- 14. ThreatEvents Table
IF OBJECT_ID('dbo.ThreatEvents', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.ThreatEvents
    (
        EventId INT IDENTITY(1,1) NOT NULL,
        UserId INT NOT NULL,
        EventType NVARCHAR(60) NOT NULL,
        Points INT NOT NULL,
        Description NVARCHAR(250) NULL,
        CreatedAt DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME(),
        CONSTRAINT PK_ThreatEvents PRIMARY KEY CLUSTERED (EventId)
    );
    PRINT 'Table ThreatEvents created.';
END
GO

-- 15. UserSessions Table
IF OBJECT_ID('dbo.UserSessions', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.UserSessions
    (
        SessionId UNIQUEIDENTIFIER NOT NULL DEFAULT NEWID(),
        UserId INT NOT NULL,
        SessionTokenHash VARBINARY(32) NOT NULL,
        DeviceName NVARCHAR(150) NULL,
        CreatedAt DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME(),
        ExpiresAt DATETIME2 NOT NULL,
        LastActivityAt DATETIME2 NULL,
        TopSecretVaultId INT NULL,
        TopSecretTokenExpiresAt DATETIME2 NULL,
        IsRevoked BIT NOT NULL DEFAULT 0,
        CONSTRAINT PK_UserSessions PRIMARY KEY CLUSTERED (SessionId),
        CONSTRAINT UQ_UserSessions_SessionTokenHash UNIQUE (SessionTokenHash)
    );
    PRINT 'Table UserSessions created.';
END
GO

-- 16. AuditLog Table (Tamper-Evident Hash Chain)
IF OBJECT_ID('dbo.AuditLog', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.AuditLog
    (
        LogId BIGINT IDENTITY(1,1) NOT NULL,
        Timestamp DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME(),
        UserId INT NULL,
        Action NVARCHAR(100) NOT NULL,
        Resource NVARCHAR(250) NULL,
        Result NVARCHAR(20) NOT NULL,
        IpOrDevice NVARCHAR(150) NULL,
        IsOverride BIT NOT NULL DEFAULT 0,
        PrevHash VARBINARY(32) NULL,
        EntryHash VARBINARY(32) NOT NULL,
        CONSTRAINT PK_AuditLog PRIMARY KEY CLUSTERED (LogId)
    );
    PRINT 'Table AuditLog created.';
END
GO

-- 17. EmailNotifications Table
IF OBJECT_ID('dbo.EmailNotifications', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.EmailNotifications
    (
        NotificationId INT IDENTITY(1,1) NOT NULL,
        UserId INT NULL,
        Email NVARCHAR(254) NOT NULL,
        NotificationType NVARCHAR(50) NOT NULL,
        Subject NVARCHAR(200) NULL,
        Status NVARCHAR(20) NOT NULL DEFAULT 'Pending',
        CreatedAt DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME(),
        SentAt DATETIME2 NULL,
        ErrorMessage NVARCHAR(500) NULL,
        CONSTRAINT PK_EmailNotifications PRIMARY KEY CLUSTERED (NotificationId)
    );
    PRINT 'Table EmailNotifications created.';
END
GO

-- 18. SystemSettings Table
IF OBJECT_ID('dbo.SystemSettings', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.SystemSettings
    (
        SettingId INT IDENTITY(1,1) NOT NULL,
        SettingKey NVARCHAR(100) NOT NULL,
        SettingValue NVARCHAR(500) NOT NULL,
        Description NVARCHAR(250) NULL,
        UpdatedAt DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME(),
        CONSTRAINT PK_SystemSettings PRIMARY KEY CLUSTERED (SettingId),
        CONSTRAINT UQ_SystemSettings_SettingKey UNIQUE (SettingKey)
    );
    PRINT 'Table SystemSettings created.';
END
GO
