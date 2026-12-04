-- ============================================================================
-- SCRIPT 09: ApplyLockedSchemaUpdates.sql
-- PROJECT: Fortress - Secure Document Vault with Threat Detection
-- DESCRIPTION: Idempotent additive migration aligning existing FortressDB
--              instances with the locked Decisions 1-4 (no row data deleted).
-- ============================================================================

USE FortressDB;
GO

SET NOCOUNT ON;

-- 1. Users brute-force cooldown & lockout metadata columns
IF COL_LENGTH('dbo.Users', 'FailedLoginAttempts') IS NULL
    ALTER TABLE dbo.Users ADD FailedLoginAttempts TINYINT NOT NULL CONSTRAINT DF_Users_FailedLoginAttempts DEFAULT 0;

IF COL_LENGTH('dbo.Users', 'LockoutExpiresAt') IS NULL
    ALTER TABLE dbo.Users ADD LockoutExpiresAt DATETIME2 NULL;

IF COL_LENGTH('dbo.Users', 'LockoutReason') IS NULL
    ALTER TABLE dbo.Users ADD LockoutReason NVARCHAR(255) NULL;

IF COL_LENGTH('dbo.Users', 'LockedAt') IS NULL
    ALTER TABLE dbo.Users ADD LockedAt DATETIME2 NULL;
GO

-- 2. UserSessions 10-minute session + vault-scoped TopSecret step-up columns
IF COL_LENGTH('dbo.UserSessions', 'TopSecretVaultId') IS NULL
    ALTER TABLE dbo.UserSessions ADD TopSecretVaultId INT NULL;

IF COL_LENGTH('dbo.UserSessions', 'TopSecretTokenExpiresAt') IS NULL
    ALTER TABLE dbo.UserSessions ADD TopSecretTokenExpiresAt DATETIME2 NULL;
GO

IF NOT EXISTS (SELECT 1 FROM sys.foreign_keys WHERE name = 'FK_UserSessions_TopSecretVault')
    ALTER TABLE dbo.UserSessions ADD CONSTRAINT FK_UserSessions_TopSecretVault
    FOREIGN KEY (TopSecretVaultId) REFERENCES dbo.Vaults(VaultId);
GO

-- 3. VaultAccess optional expiry + ShareLinks download/OTP flags
IF COL_LENGTH('dbo.VaultAccess', 'ExpiresAt') IS NULL
    ALTER TABLE dbo.VaultAccess ADD ExpiresAt DATETIME2 NULL;

IF COL_LENGTH('dbo.ShareLinks', 'AllowDownload') IS NULL
    ALTER TABLE dbo.ShareLinks ADD AllowDownload BIT NOT NULL CONSTRAINT DF_ShareLinks_AllowDownload DEFAULT 1;

IF COL_LENGTH('dbo.ShareLinks', 'RequiresOtp') IS NULL
    ALTER TABLE dbo.ShareLinks ADD RequiresOtp BIT NOT NULL CONSTRAINT DF_ShareLinks_RequiresOtp DEFAULT 1;
GO

-- 4. Standardize Vaults.Classification to canonical 'TopSecret'
IF EXISTS (SELECT 1 FROM dbo.Vaults WHERE Classification = 'Top Secret')
BEGIN
    UPDATE dbo.Vaults SET Classification = 'TopSecret' WHERE Classification = 'Top Secret';
END

IF EXISTS (
    SELECT 1 FROM sys.check_constraints
    WHERE name = 'CK_Vaults_Classification'
      AND definition LIKE '%Top Secret%'
)
BEGIN
    ALTER TABLE dbo.Vaults DROP CONSTRAINT CK_Vaults_Classification;
END

IF NOT EXISTS (SELECT 1 FROM sys.check_constraints WHERE name = 'CK_Vaults_Classification')
    ALTER TABLE dbo.Vaults ADD CONSTRAINT CK_Vaults_Classification
    CHECK (Classification IN ('Normal', 'Confidential', 'TopSecret'));
GO

-- 5. Seed brute-force cooldown settings
MERGE dbo.SystemSettings AS target
USING (VALUES
    ('MAX_FAILED_LOGIN_ATTEMPTS', '5', 'Consecutive wrong passwords before temporary login cooldown'),
    ('FAILED_LOGIN_COOLDOWN_MINUTES', '15', 'Temporary login lockout duration in minutes after max failed passwords')
) AS source (SettingKey, SettingValue, Description)
ON (target.SettingKey = source.SettingKey)
WHEN NOT MATCHED THEN
    INSERT (SettingKey, SettingValue, Description, UpdatedAt)
    VALUES (source.SettingKey, source.SettingValue, source.Description, SYSUTCDATETIME());
GO

PRINT 'Locked schema updates applied successfully.';
GO
