-- ============================================================================
-- TABLE 04: dbo.RolePermissions
-- MODULE: Module01_UserRoleManagement / Module05_AccessControl
-- DESCRIPTION: Many-to-Many bridge mapping Roles to Permissions.
-- ============================================================================

USE FortressDB;
GO

IF OBJECT_ID('dbo.RolePermissions', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.RolePermissions
    (
        RoleId       INT       NOT NULL,
        PermissionId INT       NOT NULL,
        GrantedAt    DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME(),
        CONSTRAINT PK_RolePermissions PRIMARY KEY CLUSTERED (RoleId, PermissionId)
    );
    PRINT 'Table dbo.RolePermissions created.';
END
GO

IF NOT EXISTS (SELECT 1 FROM sys.foreign_keys WHERE name = 'FK_RolePermissions_Roles')
    ALTER TABLE dbo.RolePermissions ADD CONSTRAINT FK_RolePermissions_Roles
    FOREIGN KEY (RoleId) REFERENCES dbo.Roles(RoleId) ON DELETE CASCADE;

IF NOT EXISTS (SELECT 1 FROM sys.foreign_keys WHERE name = 'FK_RolePermissions_Permissions')
    ALTER TABLE dbo.RolePermissions ADD CONSTRAINT FK_RolePermissions_Permissions
    FOREIGN KEY (PermissionId) REFERENCES dbo.Permissions(PermissionId) ON DELETE CASCADE;
GO
