-- ============================================================================
-- TABLE 13: dbo.ThreatRules
-- MODULE: Module12_ThreatScoring
-- DESCRIPTION: Configurable scoring rules mapping Threat EventTypes to points.
-- ============================================================================

USE FortressDB;
GO

IF OBJECT_ID('dbo.ThreatRules', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.ThreatRules
    (
        EventType   NVARCHAR(60)  NOT NULL,
        Points      INT           NOT NULL,
        IsEnabled   BIT           NOT NULL DEFAULT 1,
        Description NVARCHAR(250) NULL,
        UpdatedAt   DATETIME2     NOT NULL DEFAULT SYSUTCDATETIME(),
        CONSTRAINT PK_ThreatRules PRIMARY KEY CLUSTERED (EventType)
    );
    PRINT 'Table dbo.ThreatRules created.';
END
GO

IF NOT EXISTS (SELECT 1 FROM sys.check_constraints WHERE name = 'CK_ThreatRules_Points')
    ALTER TABLE dbo.ThreatRules ADD CONSTRAINT CK_ThreatRules_Points
    CHECK (Points BETWEEN 0 AND 100);
GO
