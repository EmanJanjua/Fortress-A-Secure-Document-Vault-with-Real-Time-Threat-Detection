-- ============================================================================
-- TABLE 12: dbo.LoginAttempts
-- MODULE: Module01_UserRoleManagement / Module02_Authentication
-- DESCRIPTION: Historical log of login successes/failures, device, and IP.
-- ============================================================================

USE FortressDB;
GO

IF OBJECT_ID('dbo.LoginAttempts', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.LoginAttempts
    (
        AttemptId  INT IDENTITY(1,1) NOT NULL,
        UserId     INT               NULL,
        Email      NVARCHAR(254)     NOT NULL,
        Success    BIT               NOT NULL,
        Timestamp  DATETIME2         NOT NULL DEFAULT SYSUTCDATETIME(),
        DeviceName NVARCHAR(150)     NULL,
        IpAddress  NVARCHAR(45)      NULL,
        CONSTRAINT PK_LoginAttempts PRIMARY KEY CLUSTERED (AttemptId)
    );
    PRINT 'Table dbo.LoginAttempts created.';
END
GO

IF NOT EXISTS (SELECT 1 FROM sys.foreign_keys WHERE name = 'FK_LoginAttempts_Users')
    ALTER TABLE dbo.LoginAttempts ADD CONSTRAINT FK_LoginAttempts_Users
    FOREIGN KEY (UserId) REFERENCES dbo.Users(UserId);

IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_LoginAttempts_User_Timestamp' AND object_id = OBJECT_ID('dbo.LoginAttempts'))
    CREATE NONCLUSTERED INDEX IX_LoginAttempts_User_Timestamp
    ON dbo.LoginAttempts(UserId, Timestamp DESC)
    INCLUDE (Success, Email, DeviceName, IpAddress);
GO
