-- ============================================================================
-- TABLE 11: dbo.OtpCodes
-- MODULE: Module03_OTPVerification
-- DESCRIPTION: Stores salted SHA-256 OTP hashes for REGISTER, LOGIN, RESET,
--              and SENSITIVE_ACTION (including TopSecret step-up).
-- ============================================================================

USE FortressDB;
GO

IF OBJECT_ID('dbo.OtpCodes', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.OtpCodes
    (
        OtpId       INT IDENTITY(1,1) NOT NULL,
        UserId      INT               NOT NULL,
        CodeHash    VARBINARY(32)     NOT NULL,
        Salt        VARBINARY(32)     NOT NULL,
        Purpose     NVARCHAR(30)      NOT NULL,
        ExpiresAt   DATETIME2         NOT NULL,
        Attempts    INT               NOT NULL DEFAULT 0,
        ResendCount INT               NOT NULL DEFAULT 0,
        LastSentAt  DATETIME2         NOT NULL,
        IsUsed      BIT               NOT NULL DEFAULT 0,
        CreatedAt   DATETIME2         NOT NULL DEFAULT SYSUTCDATETIME(),
        CONSTRAINT PK_OtpCodes PRIMARY KEY CLUSTERED (OtpId)
    );
    PRINT 'Table dbo.OtpCodes created.';
END
GO

IF NOT EXISTS (SELECT 1 FROM sys.foreign_keys WHERE name = 'FK_OtpCodes_Users')
    ALTER TABLE dbo.OtpCodes ADD CONSTRAINT FK_OtpCodes_Users
    FOREIGN KEY (UserId) REFERENCES dbo.Users(UserId);

IF NOT EXISTS (SELECT 1 FROM sys.check_constraints WHERE name = 'CK_OtpCodes_Attempts')
    ALTER TABLE dbo.OtpCodes ADD CONSTRAINT CK_OtpCodes_Attempts
    CHECK (Attempts BETWEEN 0 AND 3);

IF NOT EXISTS (SELECT 1 FROM sys.check_constraints WHERE name = 'CK_OtpCodes_ResendCount')
    ALTER TABLE dbo.OtpCodes ADD CONSTRAINT CK_OtpCodes_ResendCount
    CHECK (ResendCount BETWEEN 0 AND 3);

IF NOT EXISTS (SELECT 1 FROM sys.check_constraints WHERE name = 'CK_OtpCodes_Purpose')
    ALTER TABLE dbo.OtpCodes ADD CONSTRAINT CK_OtpCodes_Purpose
    CHECK (Purpose IN ('REGISTER', 'LOGIN', 'RESET', 'SENSITIVE_ACTION'));

IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_OtpCodes_User_Purpose' AND object_id = OBJECT_ID('dbo.OtpCodes'))
    CREATE NONCLUSTERED INDEX IX_OtpCodes_User_Purpose
    ON dbo.OtpCodes(UserId, Purpose, IsUsed)
    INCLUDE (CodeHash, Salt, ExpiresAt, Attempts);
GO
