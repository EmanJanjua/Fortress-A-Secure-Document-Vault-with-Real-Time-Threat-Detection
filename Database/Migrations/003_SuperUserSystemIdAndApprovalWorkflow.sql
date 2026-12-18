-- ============================================================================
-- MIGRATION 003: Super User System ID, Mandatory Password Change & Approval Workflow
-- DESCRIPTION: Idempotent additive migration updating dbo.Users to support:
--              1. Unique SystemId for protected Super User bootstrap & login
--              2. MustChangePassword flag for initial temporary password rotation
--              3. PendingApproval / Rejected registration statuses & metadata
--              4. Single-Super-User uniqueness enforcement (IsSystemAccount = 1)
-- ============================================================================

USE FortressDB;
GO

SET NOCOUNT ON;
SET ANSI_NULLS ON;
SET QUOTED_IDENTIFIER ON;

-- 1. Add additive columns to dbo.Users (preserves all existing rows)
IF COL_LENGTH('dbo.Users', 'SystemId') IS NULL
    ALTER TABLE dbo.Users ADD SystemId NVARCHAR(64) NULL;

IF COL_LENGTH('dbo.Users', 'MustChangePassword') IS NULL
    ALTER TABLE dbo.Users ADD MustChangePassword BIT NOT NULL CONSTRAINT DF_Users_MustChangePassword DEFAULT 0;

IF COL_LENGTH('dbo.Users', 'ApprovedBy') IS NULL
    ALTER TABLE dbo.Users ADD ApprovedBy INT NULL;

IF COL_LENGTH('dbo.Users', 'ApprovedAt') IS NULL
    ALTER TABLE dbo.Users ADD ApprovedAt DATETIME2 NULL;

IF COL_LENGTH('dbo.Users', 'RejectedReason') IS NULL
    ALTER TABLE dbo.Users ADD RejectedReason NVARCHAR(255) NULL;
GO

-- 2. Expand CK_Users_Status to include PendingApproval and Rejected
IF EXISTS (SELECT 1 FROM sys.check_constraints WHERE name = 'CK_Users_Status')
    ALTER TABLE dbo.Users DROP CONSTRAINT CK_Users_Status;

ALTER TABLE dbo.Users ADD CONSTRAINT CK_Users_Status
CHECK (Status IN ('PendingVerification', 'PendingApproval', 'Rejected', 'Active', 'Locked', 'Frozen', 'Expired', 'Disabled'));
GO

-- 3. Add self-referencing FK for ApprovedBy and filtered unique indexes
SET ANSI_NULLS ON;
SET QUOTED_IDENTIFIER ON;
IF NOT EXISTS (SELECT 1 FROM sys.foreign_keys WHERE name = 'FK_Users_ApprovedBy')
    ALTER TABLE dbo.Users ADD CONSTRAINT FK_Users_ApprovedBy
    FOREIGN KEY (ApprovedBy) REFERENCES dbo.Users(UserId);

IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'UX_Users_SystemId' AND object_id = OBJECT_ID('dbo.Users'))
    CREATE UNIQUE NONCLUSTERED INDEX UX_Users_SystemId
    ON dbo.Users(SystemId)
    WHERE SystemId IS NOT NULL;

IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'UX_Users_SingleSystemAccount' AND object_id = OBJECT_ID('dbo.Users'))
    CREATE UNIQUE NONCLUSTERED INDEX UX_Users_SingleSystemAccount
    ON dbo.Users(IsSystemAccount)
    WHERE IsSystemAccount = 1;
GO

-- 4. Backfill SystemId and first-login password rotation on existing bootstrap Super User if missing
SET ANSI_NULLS ON;
SET QUOTED_IDENTIFIER ON;
IF EXISTS (SELECT 1 FROM dbo.Users WHERE IsSystemAccount = 1 AND SystemId IS NULL)
BEGIN
    UPDATE dbo.Users
    SET SystemId = 'SYS-ADMIN-001',
        MustChangePassword = 1,
        UpdatedAt = SYSUTCDATETIME()
    WHERE IsSystemAccount = 1
      AND SystemId IS NULL;

    PRINT 'Assigned default SystemId (SYS-ADMIN-001) and MustChangePassword=1 to existing Super User.';
END
GO

PRINT 'Migration 003 (SuperUser SystemId & Approval Workflow) applied cleanly.';
GO
