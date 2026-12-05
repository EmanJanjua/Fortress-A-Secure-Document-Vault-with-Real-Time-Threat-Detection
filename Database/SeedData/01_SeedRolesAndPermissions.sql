-- ============================================================================
-- SEED 01: Roles, Permissions, and RolePermissions Matrix
-- MODULE: Module01_UserRoleManagement / Module05_AccessControl
-- ============================================================================

USE FortressDB;
GO

SET NOCOUNT ON;

-- 1. Seed the 6 system roles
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

-- 2. Seed all 13 permissions
MERGE dbo.Permissions AS target
USING (VALUES
    ('USER_MANAGE',   'Manage user accounts and profiles'),
    ('USER_LOCK',     'Lock user accounts'),
    ('USER_UNLOCK',   'Unlock user accounts'),
    ('ROLE_CHANGE',   'Promote or demote user roles'),
    ('VAULT_CREATE',  'Create document vaults'),
    ('VAULT_UPDATE',  'Update owned vaults and set classifications'),
    ('FILE_VIEW',     'View file metadata in permitted vaults'),
    ('FILE_UPLOAD',   'Upload files to permitted vaults'),
    ('FILE_DOWNLOAD', 'Download file content from permitted vaults'),
    ('FILE_SHARE',    'Generate temporary sharing links for files'),
    ('THREAT_VIEW',   'View security dashboard and threat event telemetry'),
    ('AUDIT_VIEW',    'View audit logs'),
    ('AUDIT_VERIFY',  'Verify cryptographic audit hash chain integrity')
) AS source (Code, Description)
ON (target.Code = source.Code)
WHEN NOT MATCHED THEN
    INSERT (Code, Description) VALUES (source.Code, source.Description);

PRINT 'Permissions seeded successfully.';
GO

-- 3. Map Roles to Permissions (33 grants total)
WITH RolePermMapping AS (
    SELECT 'Super User' AS RoleName, Code AS PermissionCode FROM dbo.Permissions
    UNION ALL
    SELECT 'Security Admin', Code FROM dbo.Permissions
    WHERE Code IN ('USER_LOCK', 'USER_UNLOCK', 'THREAT_VIEW', 'AUDIT_VIEW', 'AUDIT_VERIFY')
    UNION ALL
    SELECT 'Vault Manager', Code FROM dbo.Permissions
    WHERE Code IN ('VAULT_CREATE', 'VAULT_UPDATE', 'FILE_VIEW', 'FILE_UPLOAD', 'FILE_DOWNLOAD', 'FILE_SHARE')
    UNION ALL
    SELECT 'Member', Code FROM dbo.Permissions
    WHERE Code IN ('FILE_VIEW', 'FILE_UPLOAD', 'FILE_DOWNLOAD', 'FILE_SHARE')
    UNION ALL
    SELECT 'Guest', Code FROM dbo.Permissions
    WHERE Code IN ('FILE_VIEW', 'FILE_DOWNLOAD')
    UNION ALL
    SELECT 'Auditor', Code FROM dbo.Permissions
    WHERE Code IN ('AUDIT_VIEW', 'AUDIT_VERIFY', 'THREAT_VIEW')
)
INSERT INTO dbo.RolePermissions (RoleId, PermissionId, GrantedAt)
SELECT R.RoleId, P.PermissionId, SYSUTCDATETIME()
FROM RolePermMapping M
INNER JOIN dbo.Roles R       ON M.RoleName = R.RoleName
INNER JOIN dbo.Permissions P ON M.PermissionCode = P.Code
WHERE NOT EXISTS (
    SELECT 1 FROM dbo.RolePermissions RP
    WHERE RP.RoleId = R.RoleId AND RP.PermissionId = P.PermissionId
);

PRINT 'RolePermissions mapped successfully.';
GO
