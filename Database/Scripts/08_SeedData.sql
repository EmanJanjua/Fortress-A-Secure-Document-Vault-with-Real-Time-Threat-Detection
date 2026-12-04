-- ============================================================================
-- SCRIPT 08: SeedData.sql
-- PROJECT: Fortress - Secure Document Vault with Threat Detection
-- DESCRIPTION: Seeds initial roles, permissions, role-permissions, threat rules,
--              system configuration settings, and initial bootstrap Super User.
-- ============================================================================

USE FortressDB;
GO

SET NOCOUNT ON;

-- ----------------------------------------------------------------------------
-- 1. Seed Roles
-- ----------------------------------------------------------------------------
IF NOT EXISTS (SELECT 1 FROM dbo.Roles WHERE RoleName = 'Super User')
    INSERT INTO dbo.Roles (RoleName, Description) VALUES ('Super User', 'Complete system owner; undeletable; override powers');

IF NOT EXISTS (SELECT 1 FROM dbo.Roles WHERE RoleName = 'Security Admin')
    INSERT INTO dbo.Roles (RoleName, Description) VALUES ('Security Admin', 'Security and threat monitoring; lock/unlock accounts');

IF NOT EXISTS (SELECT 1 FROM dbo.Roles WHERE RoleName = 'Vault Manager')
    INSERT INTO dbo.Roles (RoleName, Description) VALUES ('Vault Manager', 'Creates and manages vaults, classifications, and access permissions');

IF NOT EXISTS (SELECT 1 FROM dbo.Roles WHERE RoleName = 'Member')
    INSERT INTO dbo.Roles (RoleName, Description) VALUES ('Member', 'Standard user; upload, download, and share within granted permissions');

IF NOT EXISTS (SELECT 1 FROM dbo.Roles WHERE RoleName = 'Guest')
    INSERT INTO dbo.Roles (RoleName, Description) VALUES ('Guest', 'External user with time-limited access to shared resources only');

IF NOT EXISTS (SELECT 1 FROM dbo.Roles WHERE RoleName = 'Auditor')
    INSERT INTO dbo.Roles (RoleName, Description) VALUES ('Auditor', 'Compliance reviewer; read-only audit log access and chain verification');

PRINT 'Roles seeded successfully.';
GO

-- ----------------------------------------------------------------------------
-- 2. Seed Permissions
-- ----------------------------------------------------------------------------
MERGE dbo.Permissions AS target
USING (VALUES
    ('USER_MANAGE', 'Manage user accounts and profiles'),
    ('USER_LOCK', 'Lock user accounts'),
    ('USER_UNLOCK', 'Unlock user accounts'),
    ('ROLE_CHANGE', 'Promote or demote user roles'),
    ('VAULT_CREATE', 'Create document vaults'),
    ('VAULT_UPDATE', 'Update owned vaults and set classifications'),
    ('FILE_VIEW', 'View file metadata in permitted vaults'),
    ('FILE_UPLOAD', 'Upload files to permitted vaults'),
    ('FILE_DOWNLOAD', 'Download file content from permitted vaults'),
    ('FILE_SHARE', 'Generate temporary sharing links for files'),
    ('THREAT_VIEW', 'View security dashboard and threat event telemetry'),
    ('AUDIT_VIEW', 'View audit logs'),
    ('AUDIT_VERIFY', 'Verify cryptographic audit hash chain integrity')
) AS source (Code, Description)
ON (target.Code = source.Code)
WHEN NOT MATCHED THEN
    INSERT (Code, Description) VALUES (source.Code, source.Description);

PRINT 'Permissions seeded successfully.';
GO

-- ----------------------------------------------------------------------------
-- 3. Seed RolePermissions
-- ----------------------------------------------------------------------------
-- Helper CTE to map RoleName and PermissionCode
WITH RolePermMapping AS (
    -- Super User: All permissions
    SELECT 'Super User' AS RoleName, Code AS PermissionCode FROM dbo.Permissions
    UNION ALL
    -- Security Admin
    SELECT 'Security Admin', Code FROM dbo.Permissions
    WHERE Code IN ('USER_LOCK', 'USER_UNLOCK', 'THREAT_VIEW', 'AUDIT_VIEW', 'AUDIT_VERIFY')
    UNION ALL
    -- Vault Manager
    SELECT 'Vault Manager', Code FROM dbo.Permissions
    WHERE Code IN ('VAULT_CREATE', 'VAULT_UPDATE', 'FILE_VIEW', 'FILE_UPLOAD', 'FILE_DOWNLOAD', 'FILE_SHARE')
    UNION ALL
    -- Member
    SELECT 'Member', Code FROM dbo.Permissions
    WHERE Code IN ('FILE_VIEW', 'FILE_UPLOAD', 'FILE_DOWNLOAD', 'FILE_SHARE')
    UNION ALL
    -- Guest
    SELECT 'Guest', Code FROM dbo.Permissions
    WHERE Code IN ('FILE_VIEW', 'FILE_DOWNLOAD')
    UNION ALL
    -- Auditor
    SELECT 'Auditor', Code FROM dbo.Permissions
    WHERE Code IN ('AUDIT_VIEW', 'AUDIT_VERIFY', 'THREAT_VIEW')
)
INSERT INTO dbo.RolePermissions (RoleId, PermissionId, GrantedAt)
SELECT R.RoleId, P.PermissionId, SYSUTCDATETIME()
FROM RolePermMapping M
INNER JOIN dbo.Roles R ON M.RoleName = R.RoleName
INNER JOIN dbo.Permissions P ON M.PermissionCode = P.Code
WHERE NOT EXISTS (
    SELECT 1 FROM dbo.RolePermissions RP
    WHERE RP.RoleId = R.RoleId AND RP.PermissionId = P.PermissionId
);

PRINT 'RolePermissions mapped successfully.';
GO

-- ----------------------------------------------------------------------------
-- 4. Seed ThreatRules
-- ----------------------------------------------------------------------------
MERGE dbo.ThreatRules AS target
USING (VALUES
    ('WRONG_PASSWORD', 10, 1, 'Incorrect password entered during authentication'),
    ('WRONG_OTP', 15, 1, 'Incorrect OTP code entered'),
    ('UNUSUAL_HOUR', 10, 1, 'Login activity outside normal business hours'),
    ('EXCESS_DOWNLOAD', 25, 1, 'More than 5 file downloads in 2 minutes'),
    ('ACCESS_DENIED', 5, 1, 'Authorization check failed in AccessGuard'),
    ('NEW_DEVICE', 10, 1, 'Login from an unrecognized device or IP'),
    ('EXPIRED_SHARE', 10, 1, 'Attempted access to an expired or exhausted share link')
) AS source (EventType, Points, IsEnabled, Description)
ON (target.EventType = source.EventType)
WHEN NOT MATCHED THEN
    INSERT (EventType, Points, IsEnabled, Description, UpdatedAt)
    VALUES (source.EventType, source.Points, source.IsEnabled, source.Description, SYSUTCDATETIME())
WHEN MATCHED THEN
    UPDATE SET Points = source.Points, Description = source.Description, UpdatedAt = SYSUTCDATETIME();

PRINT 'ThreatRules seeded successfully.';
GO

-- ----------------------------------------------------------------------------
-- 5. Seed SystemSettings
-- ----------------------------------------------------------------------------
MERGE dbo.SystemSettings AS target
USING (VALUES
    ('OTP_EXPIRY_MINUTES', '5', 'OTP validity duration in minutes'),
    ('OTP_MAX_ATTEMPTS', '3', 'Maximum invalid verification attempts allowed per OTP'),
    ('OTP_RESEND_COOLDOWN', '60', 'Cooldown in seconds required before requesting a new OTP'),
    ('THREAT_SUSPICIOUS_LIMIT', '40', 'Threshold at which user requires step-up verification'),
    ('THREAT_CRITICAL_LIMIT', '70', 'Threshold at which user account is locked automatically'),
    ('SHARE_LINK_DURATION', '10', 'Default lifetime for temporary share links in minutes'),
    ('MAX_FAILED_LOGIN_ATTEMPTS', '5', 'Consecutive wrong passwords before temporary login cooldown'),
    ('FAILED_LOGIN_COOLDOWN_MINUTES', '15', 'Temporary login lockout duration in minutes after max failed passwords')
) AS source (SettingKey, SettingValue, Description)
ON (target.SettingKey = source.SettingKey)
WHEN NOT MATCHED THEN
    INSERT (SettingKey, SettingValue, Description, UpdatedAt)
    VALUES (source.SettingKey, source.SettingValue, source.Description, SYSUTCDATETIME());

PRINT 'SystemSettings seeded successfully.';
GO

-- ----------------------------------------------------------------------------
-- 6. Seed Initial Super User Account
-- Default Email: admin@fortress.local
-- Default Password: Admin@Fortress2026!
-- ----------------------------------------------------------------------------
DECLARE @SuperUserRoleId INT;
SELECT @SuperUserRoleId = RoleId FROM dbo.Roles WHERE RoleName = 'Super User';

IF NOT EXISTS (SELECT 1 FROM dbo.Users WHERE EmailNormalized = 'ADMIN@FORTRESS.LOCAL')
BEGIN
    INSERT INTO dbo.Users
    (
        FullName,
        Email,
        EmailNormalized,
        PasswordHash,
        Salt,
        RoleId,
        Status,
        ExpiryDate,
        ThreatScore,
        IsSystemAccount,
        CreatedAt
    )
    VALUES
    (
        'Super User Admin',
        'admin@fortress.local',
        'ADMIN@FORTRESS.LOCAL',
        0x1C9FCF3D7706CC26D099225840198781B9EA37B4A3801BA5B8B8C2DA9494E6DB4455175DEC3D96DA2A741DAF06D39BEAD02EA5A3F0E99903821131F9A778ACE2,
        0x0102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F20,
        @SuperUserRoleId,
        'Active',
        NULL,
        0,
        1,  -- IsSystemAccount = 1 (Protected against deletion and demotion)
        SYSUTCDATETIME()
    );
    PRINT 'Initial Super User (admin@fortress.local) seeded successfully.';
END
ELSE
BEGIN
    PRINT 'Super User already exists.';
END
GO
