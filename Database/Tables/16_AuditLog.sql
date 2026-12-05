-- ============================================================================
-- TABLE 16: dbo.AuditLog
-- MODULE: Module13_AuditLogging / Module14_AuditHashChain
-- DESCRIPTION: Append-only tamper-evident audit trail linked by SHA-256 chain
--              (PrevHash -> EntryHash).
-- ============================================================================

USE FortressDB;
GO

IF OBJECT_ID('dbo.AuditLog', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.AuditLog
    (
        LogId      BIGINT IDENTITY(1,1) NOT NULL,
        Timestamp  DATETIME2            NOT NULL DEFAULT SYSUTCDATETIME(),
        UserId     INT                  NULL,
        Action     NVARCHAR(100)        NOT NULL,
        Resource   NVARCHAR(250)        NULL,
        Result     NVARCHAR(20)         NOT NULL,
        IpOrDevice NVARCHAR(150)        NULL,
        IsOverride BIT                  NOT NULL DEFAULT 0,
        PrevHash   VARBINARY(32)        NULL,
        EntryHash  VARBINARY(32)        NOT NULL,
        CONSTRAINT PK_AuditLog PRIMARY KEY CLUSTERED (LogId)
    );
    PRINT 'Table dbo.AuditLog created.';
END
GO

IF NOT EXISTS (SELECT 1 FROM sys.foreign_keys WHERE name = 'FK_AuditLog_Users')
    ALTER TABLE dbo.AuditLog ADD CONSTRAINT FK_AuditLog_Users
    FOREIGN KEY (UserId) REFERENCES dbo.Users(UserId);

IF NOT EXISTS (SELECT 1 FROM sys.check_constraints WHERE name = 'CK_AuditLog_Result')
    ALTER TABLE dbo.AuditLog ADD CONSTRAINT CK_AuditLog_Result
    CHECK (Result IN ('Allowed', 'Denied'));

IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_AuditLog_Timestamp' AND object_id = OBJECT_ID('dbo.AuditLog'))
    CREATE NONCLUSTERED INDEX IX_AuditLog_Timestamp
    ON dbo.AuditLog(Timestamp DESC)
    INCLUDE (UserId, Action, Resource, Result, IsOverride);
GO
