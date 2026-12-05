-- ============================================================================
-- TABLE 18: dbo.SystemSettings
-- MODULE: Module17_SystemConfiguration
-- DESCRIPTION: Key-value security policies managed by Super User.
-- ============================================================================

USE FortressDB;
GO

IF OBJECT_ID('dbo.SystemSettings', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.SystemSettings
    (
        SettingId    INT IDENTITY(1,1) NOT NULL,
        SettingKey   NVARCHAR(100)     NOT NULL,
        SettingValue NVARCHAR(500)     NOT NULL,
        Description  NVARCHAR(250)     NULL,
        UpdatedAt    DATETIME2         NOT NULL DEFAULT SYSUTCDATETIME(),
        CONSTRAINT PK_SystemSettings            PRIMARY KEY CLUSTERED (SettingId),
        CONSTRAINT UQ_SystemSettings_SettingKey UNIQUE (SettingKey)
    );
    PRINT 'Table dbo.SystemSettings created.';
END
GO
