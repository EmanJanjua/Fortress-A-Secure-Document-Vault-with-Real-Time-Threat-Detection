-- ============================================================================
-- TABLE 17: dbo.EmailNotifications
-- MODULE: Module15_Notifications
-- DESCRIPTION: Persistent audit queue of outbound OTP, alert, and share emails.
-- ============================================================================

USE FortressDB;
GO

IF OBJECT_ID('dbo.EmailNotifications', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.EmailNotifications
    (
        NotificationId   INT IDENTITY(1,1) NOT NULL,
        UserId           INT               NULL,
        Email            NVARCHAR(254)     NOT NULL,
        NotificationType NVARCHAR(50)      NOT NULL,
        Subject          NVARCHAR(200)     NULL,
        Status           NVARCHAR(20)      NOT NULL DEFAULT 'Pending',
        CreatedAt        DATETIME2         NOT NULL DEFAULT SYSUTCDATETIME(),
        SentAt           DATETIME2         NULL,
        ErrorMessage     NVARCHAR(500)     NULL,
        CONSTRAINT PK_EmailNotifications PRIMARY KEY CLUSTERED (NotificationId)
    );
    PRINT 'Table dbo.EmailNotifications created.';
END
GO

IF NOT EXISTS (SELECT 1 FROM sys.foreign_keys WHERE name = 'FK_EmailNotifications_Users')
    ALTER TABLE dbo.EmailNotifications ADD CONSTRAINT FK_EmailNotifications_Users
    FOREIGN KEY (UserId) REFERENCES dbo.Users(UserId);

IF NOT EXISTS (SELECT 1 FROM sys.check_constraints WHERE name = 'CK_EmailNotifications_Status')
    ALTER TABLE dbo.EmailNotifications ADD CONSTRAINT CK_EmailNotifications_Status
    CHECK (Status IN ('Pending', 'Sent', 'Failed'));
GO
