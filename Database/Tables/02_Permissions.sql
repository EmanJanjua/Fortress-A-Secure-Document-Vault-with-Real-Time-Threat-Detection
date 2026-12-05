-- ============================================================================
-- TABLE 02: dbo.Permissions
-- MODULE: Module01_UserRoleManagement / Module05_AccessControl
-- DESCRIPTION: Defines fine-grained permission codes checked by AccessGuard.
-- ============================================================================

USE FortressDB;
GO

IF OBJECT_ID('dbo.Permissions', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.Permissions
    (
        PermissionId INT IDENTITY(1,1) NOT NULL,
        Code         NVARCHAR(60)      NOT NULL,
        Description  NVARCHAR(250)     NULL,
        CONSTRAINT PK_Permissions      PRIMARY KEY CLUSTERED (PermissionId),
        CONSTRAINT UQ_Permissions_Code UNIQUE (Code)
    );
    PRINT 'Table dbo.Permissions created.';
END
GO
