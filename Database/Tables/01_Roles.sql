-- ============================================================================
-- TABLE 01: dbo.Roles
-- MODULE: Module01_UserRoleManagement
-- DESCRIPTION: Stores the 6 fixed Fortress system roles.
-- ============================================================================

USE FortressDB;
GO

IF OBJECT_ID('dbo.Roles', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.Roles
    (
        RoleId      INT IDENTITY(1,1) NOT NULL,
        RoleName    NVARCHAR(50)      NOT NULL,
        Description NVARCHAR(250)     NULL,
        CreatedAt   DATETIME2         NOT NULL DEFAULT SYSUTCDATETIME(),
        CONSTRAINT PK_Roles          PRIMARY KEY CLUSTERED (RoleId),
        CONSTRAINT UQ_Roles_RoleName UNIQUE (RoleName)
    );
    PRINT 'Table dbo.Roles created.';
END
GO
