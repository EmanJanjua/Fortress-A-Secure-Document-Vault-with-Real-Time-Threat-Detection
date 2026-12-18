-- ============================================================================
-- MIGRATION 004: Post-Approval Password Setup & Secure Super User Replacement
-- DESCRIPTION:
--   1. Pre-migration checks validating single active Super User and hash integrity.
--   2. Adds SetupTokenHash, SetupTokenExpiresAt, and TempPasswordExpiresAt to dbo.Users.
--   3. Expands CK_Users_Status with 'ApprovedPendingPassword'.
--   4. Adds CK_Users_ActiveRequiresPassword ensuring active accounts have 64/32 PBKDF2 credentials.
--   5. Provisions least-privilege SQL principals:
--      - FortressSuccessionInternal (WITHOUT LOGIN, used exclusively via EXECUTE AS in sp_ReplaceSuperUser)
--      - FortressAppUser            (normal app principal: DENY EXECUTE on sp_ReplaceSuperUser & DENY direct system-flag updates)
--      - FortressSuccessionOperator (dedicated succession channel principal: GRANT EXECUTE on sp_ReplaceSuperUser)
-- ============================================================================

USE FortressDB;
GO

SET NOCOUNT ON;
SET XACT_ABORT ON;
SET ANSI_NULLS ON;
SET QUOTED_IDENTIFIER ON;
GO

-- ============================================================================
-- PRE-MIGRATION VALIDATION CHECKS (Non-destructive)
-- ============================================================================
IF OBJECT_ID('dbo.Users', 'U') IS NULL
    THROW 50401, 'Pre-migration check failed: dbo.Users does not exist.', 1;

IF (SELECT COUNT(*) FROM dbo.Users WHERE IsSystemAccount = 1 AND Status = 'Active') <> 1
    THROW 50402, 'Pre-migration check failed: Expected exactly one active Super User before Migration 004.', 1;

IF EXISTS (
    SELECT 1 FROM dbo.Users
    WHERE Status = 'Active'
      AND (DATALENGTH(PasswordHash) <> 64 OR DATALENGTH(Salt) <> 32)
)
    THROW 50403, 'Pre-migration check failed: Found Active user without valid 64/32-byte credentials.', 1;
GO

-- ============================================================================
-- STEP 1: Add SetupTokenHash, SetupTokenExpiresAt, and TempPasswordExpiresAt
-- ============================================================================
SET ANSI_NULLS ON;
SET QUOTED_IDENTIFIER ON;

IF COL_LENGTH('dbo.Users', 'SetupTokenHash') IS NULL
    ALTER TABLE dbo.Users ADD SetupTokenHash VARBINARY(32) NULL;

IF COL_LENGTH('dbo.Users', 'SetupTokenExpiresAt') IS NULL
    ALTER TABLE dbo.Users ADD SetupTokenExpiresAt DATETIME2 NULL;

IF COL_LENGTH('dbo.Users', 'TempPasswordExpiresAt') IS NULL
    ALTER TABLE dbo.Users ADD TempPasswordExpiresAt DATETIME2 NULL;
GO

-- ============================================================================
-- STEP 2: Expand CK_Users_Status & Enforce CK_Users_ActiveRequiresPassword
-- ============================================================================
SET ANSI_NULLS ON;
SET QUOTED_IDENTIFIER ON;

IF EXISTS (SELECT 1 FROM sys.check_constraints WHERE name = 'CK_Users_Status' AND parent_object_id = OBJECT_ID('dbo.Users'))
    ALTER TABLE dbo.Users DROP CONSTRAINT CK_Users_Status;

ALTER TABLE dbo.Users ADD CONSTRAINT CK_Users_Status
CHECK (Status IN (
    'PendingVerification',
    'PendingApproval',
    'ApprovedPendingPassword',
    'Rejected',
    'Active',
    'Locked',
    'Frozen',
    'Expired',
    'Disabled'
));

IF EXISTS (SELECT 1 FROM sys.check_constraints WHERE name = 'CK_Users_ActiveRequiresPassword' AND parent_object_id = OBJECT_ID('dbo.Users'))
    ALTER TABLE dbo.Users DROP CONSTRAINT CK_Users_ActiveRequiresPassword;

ALTER TABLE dbo.Users ADD CONSTRAINT CK_Users_ActiveRequiresPassword
CHECK (
    Status IN ('PendingVerification', 'PendingApproval', 'ApprovedPendingPassword', 'Rejected', 'Disabled')
    OR (DATALENGTH(PasswordHash) = 64 AND DATALENGTH(Salt) = 32)
);
GO

-- ============================================================================
-- STEP 3: Create Internal & Separated SQL Database Principals (Least Privilege)
-- ============================================================================
SET ANSI_NULLS ON;
SET QUOTED_IDENTIFIER ON;

IF DATABASE_PRINCIPAL_ID('FortressSuccessionInternal') IS NULL
    CREATE USER FortressSuccessionInternal WITHOUT LOGIN;

IF DATABASE_PRINCIPAL_ID('FortressAppUser') IS NULL
    CREATE USER FortressAppUser WITHOUT LOGIN;

IF DATABASE_PRINCIPAL_ID('FortressSuccessionOperator') IS NULL
    CREATE USER FortressSuccessionOperator WITHOUT LOGIN;

-- Internal module context used strictly by dbo.sp_ReplaceSuperUser (no login, no direct client access)
GRANT SELECT, INSERT, UPDATE ON OBJECT::dbo.Users TO FortressSuccessionInternal;
GRANT UPDATE ON OBJECT::dbo.UserSessions TO FortressSuccessionInternal;

-- Normal application principal: CRUD on runtime objects, DENIED from Super User system columns & replacement SP
GRANT SELECT, INSERT, UPDATE ON OBJECT::dbo.Users TO FortressAppUser;
GRANT SELECT, INSERT, UPDATE ON OBJECT::dbo.UserSessions TO FortressAppUser;
GRANT SELECT, INSERT ON OBJECT::dbo.AuditLog TO FortressAppUser;
DENY UPDATE (IsSystemAccount, RoleId, SystemId) ON OBJECT::dbo.Users TO FortressAppUser;

IF OBJECT_ID('dbo.sp_RegisterUser', 'P') IS NOT NULL
    GRANT EXECUTE ON OBJECT::dbo.sp_RegisterUser TO FortressAppUser;
IF OBJECT_ID('dbo.sp_GetUserPermissions', 'P') IS NOT NULL
    GRANT EXECUTE ON OBJECT::dbo.sp_GetUserPermissions TO FortressAppUser;
IF OBJECT_ID('dbo.sp_ReplaceSuperUser', 'P') IS NOT NULL
BEGIN
    REVOKE EXECUTE ON OBJECT::dbo.sp_ReplaceSuperUser FROM PUBLIC;
    DENY EXECUTE ON OBJECT::dbo.sp_ReplaceSuperUser TO FortressAppUser;
    GRANT EXECUTE ON OBJECT::dbo.sp_ReplaceSuperUser TO FortressSuccessionOperator;
END

GRANT SELECT ON OBJECT::dbo.Users TO FortressSuccessionOperator;
GRANT SELECT, INSERT ON OBJECT::dbo.AuditLog TO FortressSuccessionOperator;
GO

-- ============================================================================
-- POST-MIGRATION VERIFICATION
-- ============================================================================
IF NOT EXISTS (SELECT 1 FROM sys.check_constraints WHERE name = 'CK_Users_ActiveRequiresPassword' AND parent_object_id = OBJECT_ID('dbo.Users'))
    THROW 50404, 'Post-migration check failed: CK_Users_ActiveRequiresPassword missing.', 1;

IF DATABASE_PRINCIPAL_ID('FortressSuccessionInternal') IS NULL
    OR DATABASE_PRINCIPAL_ID('FortressAppUser') IS NULL
    OR DATABASE_PRINCIPAL_ID('FortressSuccessionOperator') IS NULL
    THROW 50405, 'Post-migration check failed: Security principals missing.', 1;

PRINT 'Migration 004 (Approval Password Setup & Super User Replacement) applied and verified cleanly.';
GO
