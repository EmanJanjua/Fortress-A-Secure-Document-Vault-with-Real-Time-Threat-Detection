-- ============================================================================
-- SCRIPT 03: CreateConstraints.sql
-- PROJECT: Fortress - Secure Document Vault with Threat Detection
-- DESCRIPTION: Applies all Foreign Keys, Check Constraints, and Defaults.
-- ============================================================================

USE FortressDB;
GO

-- ----------------------------------------------------------------------------
-- Foreign Key Constraints
-- ----------------------------------------------------------------------------

-- Users -> Roles
IF NOT EXISTS (SELECT * FROM sys.foreign_keys WHERE name = 'FK_Users_Roles')
    ALTER TABLE dbo.Users ADD CONSTRAINT FK_Users_Roles
    FOREIGN KEY (RoleId) REFERENCES dbo.Roles(RoleId);

-- RolePermissions -> Roles & Permissions
IF NOT EXISTS (SELECT * FROM sys.foreign_keys WHERE name = 'FK_RolePermissions_Roles')
    ALTER TABLE dbo.RolePermissions ADD CONSTRAINT FK_RolePermissions_Roles
    FOREIGN KEY (RoleId) REFERENCES dbo.Roles(RoleId) ON DELETE CASCADE;

IF NOT EXISTS (SELECT * FROM sys.foreign_keys WHERE name = 'FK_RolePermissions_Permissions')
    ALTER TABLE dbo.RolePermissions ADD CONSTRAINT FK_RolePermissions_Permissions
    FOREIGN KEY (PermissionId) REFERENCES dbo.Permissions(PermissionId) ON DELETE CASCADE;

-- Vaults -> Users (Owner)
IF NOT EXISTS (SELECT * FROM sys.foreign_keys WHERE name = 'FK_Vaults_Owner')
    ALTER TABLE dbo.Vaults ADD CONSTRAINT FK_Vaults_Owner
    FOREIGN KEY (OwnerId) REFERENCES dbo.Users(UserId);

-- VaultAccess -> Vaults & Users
IF NOT EXISTS (SELECT * FROM sys.foreign_keys WHERE name = 'FK_VaultAccess_Vaults')
    ALTER TABLE dbo.VaultAccess ADD CONSTRAINT FK_VaultAccess_Vaults
    FOREIGN KEY (VaultId) REFERENCES dbo.Vaults(VaultId) ON DELETE CASCADE;

IF NOT EXISTS (SELECT * FROM sys.foreign_keys WHERE name = 'FK_VaultAccess_Users')
    ALTER TABLE dbo.VaultAccess ADD CONSTRAINT FK_VaultAccess_Users
    FOREIGN KEY (UserId) REFERENCES dbo.Users(UserId);

IF NOT EXISTS (SELECT * FROM sys.foreign_keys WHERE name = 'FK_VaultAccess_GrantedBy')
    ALTER TABLE dbo.VaultAccess ADD CONSTRAINT FK_VaultAccess_GrantedBy
    FOREIGN KEY (GrantedBy) REFERENCES dbo.Users(UserId);

-- Files -> Vaults & Users
IF NOT EXISTS (SELECT * FROM sys.foreign_keys WHERE name = 'FK_Files_Vaults')
    ALTER TABLE dbo.Files ADD CONSTRAINT FK_Files_Vaults
    FOREIGN KEY (VaultId) REFERENCES dbo.Vaults(VaultId);

IF NOT EXISTS (SELECT * FROM sys.foreign_keys WHERE name = 'FK_Files_UploadedBy')
    ALTER TABLE dbo.Files ADD CONSTRAINT FK_Files_UploadedBy
    FOREIGN KEY (UploadedBy) REFERENCES dbo.Users(UserId);

-- FileVersions -> Files & Users
IF NOT EXISTS (SELECT * FROM sys.foreign_keys WHERE name = 'FK_FileVersions_Files')
    ALTER TABLE dbo.FileVersions ADD CONSTRAINT FK_FileVersions_Files
    FOREIGN KEY (FileId) REFERENCES dbo.Files(FileId) ON DELETE CASCADE;

IF NOT EXISTS (SELECT * FROM sys.foreign_keys WHERE name = 'FK_FileVersions_UploadedBy')
    ALTER TABLE dbo.FileVersions ADD CONSTRAINT FK_FileVersions_UploadedBy
    FOREIGN KEY (UploadedBy) REFERENCES dbo.Users(UserId);

-- ShareLinks -> Files & Users
IF NOT EXISTS (SELECT * FROM sys.foreign_keys WHERE name = 'FK_ShareLinks_Files')
    ALTER TABLE dbo.ShareLinks ADD CONSTRAINT FK_ShareLinks_Files
    FOREIGN KEY (FileId) REFERENCES dbo.Files(FileId);

IF NOT EXISTS (SELECT * FROM sys.foreign_keys WHERE name = 'FK_ShareLinks_CreatedBy')
    ALTER TABLE dbo.ShareLinks ADD CONSTRAINT FK_ShareLinks_CreatedBy
    FOREIGN KEY (CreatedBy) REFERENCES dbo.Users(UserId);

-- GuestInvitations -> ShareLinks & Users
IF NOT EXISTS (SELECT * FROM sys.foreign_keys WHERE name = 'FK_GuestInvitations_ShareLinks')
    ALTER TABLE dbo.GuestInvitations ADD CONSTRAINT FK_GuestInvitations_ShareLinks
    FOREIGN KEY (LinkId) REFERENCES dbo.ShareLinks(LinkId) ON DELETE CASCADE;

IF NOT EXISTS (SELECT * FROM sys.foreign_keys WHERE name = 'FK_GuestInvitations_GuestUser')
    ALTER TABLE dbo.GuestInvitations ADD CONSTRAINT FK_GuestInvitations_GuestUser
    FOREIGN KEY (GuestUserId) REFERENCES dbo.Users(UserId);

-- OtpCodes -> Users
IF NOT EXISTS (SELECT * FROM sys.foreign_keys WHERE name = 'FK_OtpCodes_Users')
    ALTER TABLE dbo.OtpCodes ADD CONSTRAINT FK_OtpCodes_Users
    FOREIGN KEY (UserId) REFERENCES dbo.Users(UserId);

-- LoginAttempts -> Users
IF NOT EXISTS (SELECT * FROM sys.foreign_keys WHERE name = 'FK_LoginAttempts_Users')
    ALTER TABLE dbo.LoginAttempts ADD CONSTRAINT FK_LoginAttempts_Users
    FOREIGN KEY (UserId) REFERENCES dbo.Users(UserId);

-- ThreatEvents -> Users & ThreatRules
IF NOT EXISTS (SELECT * FROM sys.foreign_keys WHERE name = 'FK_ThreatEvents_Users')
    ALTER TABLE dbo.ThreatEvents ADD CONSTRAINT FK_ThreatEvents_Users
    FOREIGN KEY (UserId) REFERENCES dbo.Users(UserId);

IF NOT EXISTS (SELECT * FROM sys.foreign_keys WHERE name = 'FK_ThreatEvents_ThreatRules')
    ALTER TABLE dbo.ThreatEvents ADD CONSTRAINT FK_ThreatEvents_ThreatRules
    FOREIGN KEY (EventType) REFERENCES dbo.ThreatRules(EventType);

-- UserSessions -> Users & TopSecret Vault
IF NOT EXISTS (SELECT * FROM sys.foreign_keys WHERE name = 'FK_UserSessions_Users')
    ALTER TABLE dbo.UserSessions ADD CONSTRAINT FK_UserSessions_Users
    FOREIGN KEY (UserId) REFERENCES dbo.Users(UserId);

IF NOT EXISTS (SELECT * FROM sys.foreign_keys WHERE name = 'FK_UserSessions_TopSecretVault')
    ALTER TABLE dbo.UserSessions ADD CONSTRAINT FK_UserSessions_TopSecretVault
    FOREIGN KEY (TopSecretVaultId) REFERENCES dbo.Vaults(VaultId);

-- AuditLog -> Users
IF NOT EXISTS (SELECT * FROM sys.foreign_keys WHERE name = 'FK_AuditLog_Users')
    ALTER TABLE dbo.AuditLog ADD CONSTRAINT FK_AuditLog_Users
    FOREIGN KEY (UserId) REFERENCES dbo.Users(UserId);

-- EmailNotifications -> Users
IF NOT EXISTS (SELECT * FROM sys.foreign_keys WHERE name = 'FK_EmailNotifications_Users')
    ALTER TABLE dbo.EmailNotifications ADD CONSTRAINT FK_EmailNotifications_Users
    FOREIGN KEY (UserId) REFERENCES dbo.Users(UserId);

-- ----------------------------------------------------------------------------
-- Check Constraints
-- ----------------------------------------------------------------------------

-- Users constraints
IF NOT EXISTS (SELECT * FROM sys.check_constraints WHERE name = 'CK_Users_ThreatScore')
    ALTER TABLE dbo.Users ADD CONSTRAINT CK_Users_ThreatScore
    CHECK (ThreatScore BETWEEN 0 AND 100);

IF NOT EXISTS (SELECT * FROM sys.check_constraints WHERE name = 'CK_Users_Status')
    ALTER TABLE dbo.Users ADD CONSTRAINT CK_Users_Status
    CHECK (Status IN ('PendingVerification', 'Active', 'Locked', 'Frozen', 'Expired', 'Disabled'));

-- Vaults constraints (Canonical value TopSecret; UI renders "Top Secret")
IF NOT EXISTS (SELECT * FROM sys.check_constraints WHERE name = 'CK_Vaults_Classification')
    ALTER TABLE dbo.Vaults ADD CONSTRAINT CK_Vaults_Classification
    CHECK (Classification IN ('Normal', 'Confidential', 'TopSecret'));

-- Files constraints
IF NOT EXISTS (SELECT * FROM sys.check_constraints WHERE name = 'CK_Files_SizeBytes')
    ALTER TABLE dbo.Files ADD CONSTRAINT CK_Files_SizeBytes
    CHECK (SizeBytes > 0);

IF NOT EXISTS (SELECT * FROM sys.check_constraints WHERE name = 'CK_Files_Status')
    ALTER TABLE dbo.Files ADD CONSTRAINT CK_Files_Status
    CHECK (Status IN ('Active', 'Quarantined', 'Deleted'));

-- FileVersions constraints
IF NOT EXISTS (SELECT * FROM sys.check_constraints WHERE name = 'CK_FileVersions_VersionNumber')
    ALTER TABLE dbo.FileVersions ADD CONSTRAINT CK_FileVersions_VersionNumber
    CHECK (VersionNumber > 0);

IF NOT EXISTS (SELECT * FROM sys.check_constraints WHERE name = 'CK_FileVersions_SizeBytes')
    ALTER TABLE dbo.FileVersions ADD CONSTRAINT CK_FileVersions_SizeBytes
    CHECK (SizeBytes > 0);

-- ShareLinks constraints
IF NOT EXISTS (SELECT * FROM sys.check_constraints WHERE name = 'CK_ShareLinks_MaxViews')
    ALTER TABLE dbo.ShareLinks ADD CONSTRAINT CK_ShareLinks_MaxViews
    CHECK (MaxViews > 0);

IF NOT EXISTS (SELECT * FROM sys.check_constraints WHERE name = 'CK_ShareLinks_ViewsUsed')
    ALTER TABLE dbo.ShareLinks ADD CONSTRAINT CK_ShareLinks_ViewsUsed
    CHECK (ViewsUsed >= 0 AND ViewsUsed <= MaxViews);

-- GuestInvitations constraints
IF NOT EXISTS (SELECT * FROM sys.check_constraints WHERE name = 'CK_GuestInvitations_Status')
    ALTER TABLE dbo.GuestInvitations ADD CONSTRAINT CK_GuestInvitations_Status
    CHECK (Status IN ('Pending', 'Accepted', 'Revoked'));

-- OtpCodes constraints
IF NOT EXISTS (SELECT * FROM sys.check_constraints WHERE name = 'CK_OtpCodes_Attempts')
    ALTER TABLE dbo.OtpCodes ADD CONSTRAINT CK_OtpCodes_Attempts
    CHECK (Attempts BETWEEN 0 AND 3);

IF NOT EXISTS (SELECT * FROM sys.check_constraints WHERE name = 'CK_OtpCodes_ResendCount')
    ALTER TABLE dbo.OtpCodes ADD CONSTRAINT CK_OtpCodes_ResendCount
    CHECK (ResendCount BETWEEN 0 AND 3);

IF NOT EXISTS (SELECT * FROM sys.check_constraints WHERE name = 'CK_OtpCodes_Purpose')
    ALTER TABLE dbo.OtpCodes ADD CONSTRAINT CK_OtpCodes_Purpose
    CHECK (Purpose IN ('REGISTER', 'LOGIN', 'RESET', 'SENSITIVE_ACTION'));

-- ThreatRules & ThreatEvents constraints
IF NOT EXISTS (SELECT * FROM sys.check_constraints WHERE name = 'CK_ThreatRules_Points')
    ALTER TABLE dbo.ThreatRules ADD CONSTRAINT CK_ThreatRules_Points
    CHECK (Points BETWEEN 0 AND 100);

IF NOT EXISTS (SELECT * FROM sys.check_constraints WHERE name = 'CK_ThreatEvents_Points')
    ALTER TABLE dbo.ThreatEvents ADD CONSTRAINT CK_ThreatEvents_Points
    CHECK (Points BETWEEN 0 AND 100);

-- AuditLog constraints
IF NOT EXISTS (SELECT * FROM sys.check_constraints WHERE name = 'CK_AuditLog_Result')
    ALTER TABLE dbo.AuditLog ADD CONSTRAINT CK_AuditLog_Result
    CHECK (Result IN ('Allowed', 'Denied'));

-- EmailNotifications constraints
IF NOT EXISTS (SELECT * FROM sys.check_constraints WHERE name = 'CK_EmailNotifications_Status')
    ALTER TABLE dbo.EmailNotifications ADD CONSTRAINT CK_EmailNotifications_Status
    CHECK (Status IN ('Pending', 'Sent', 'Failed'));

PRINT 'All constraints applied successfully.';
GO
