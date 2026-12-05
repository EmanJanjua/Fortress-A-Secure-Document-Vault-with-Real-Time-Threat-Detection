-- ============================================================================
-- TABLE 14: dbo.ThreatEvents
-- MODULE: Module11_ThreatDetection
-- DESCRIPTION: Security telemetry events recorded against user accounts.
-- ============================================================================

USE FortressDB;
GO

IF OBJECT_ID('dbo.ThreatEvents', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.ThreatEvents
    (
        EventId     INT IDENTITY(1,1) NOT NULL,
        UserId      INT               NOT NULL,
        EventType   NVARCHAR(60)      NOT NULL,
        Points      INT               NOT NULL,
        Description NVARCHAR(250)     NULL,
        CreatedAt   DATETIME2         NOT NULL DEFAULT SYSUTCDATETIME(),
        CONSTRAINT PK_ThreatEvents PRIMARY KEY CLUSTERED (EventId)
    );
    PRINT 'Table dbo.ThreatEvents created.';
END
GO

IF NOT EXISTS (SELECT 1 FROM sys.foreign_keys WHERE name = 'FK_ThreatEvents_Users')
    ALTER TABLE dbo.ThreatEvents ADD CONSTRAINT FK_ThreatEvents_Users
    FOREIGN KEY (UserId) REFERENCES dbo.Users(UserId);

IF NOT EXISTS (SELECT 1 FROM sys.foreign_keys WHERE name = 'FK_ThreatEvents_ThreatRules')
    ALTER TABLE dbo.ThreatEvents ADD CONSTRAINT FK_ThreatEvents_ThreatRules
    FOREIGN KEY (EventType) REFERENCES dbo.ThreatRules(EventType);

IF NOT EXISTS (SELECT 1 FROM sys.check_constraints WHERE name = 'CK_ThreatEvents_Points')
    ALTER TABLE dbo.ThreatEvents ADD CONSTRAINT CK_ThreatEvents_Points
    CHECK (Points BETWEEN 0 AND 100);

IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_ThreatEvents_User_Created' AND object_id = OBJECT_ID('dbo.ThreatEvents'))
    CREATE NONCLUSTERED INDEX IX_ThreatEvents_User_Created
    ON dbo.ThreatEvents(UserId, CreatedAt DESC)
    INCLUDE (EventType, Points);
GO
