-- ============================================================================
-- SCRIPT 07: CreateIndexes.sql
-- PROJECT: Fortress - Secure Document Vault with Threat Detection
-- DESCRIPTION: Non-clustered performance and lookup indexes.
-- ============================================================================

USE FortressDB;
GO

-- 1. Index on Users Normalized Email (High-frequency authentication lookup)
IF NOT EXISTS (SELECT * FROM sys.indexes WHERE name = 'IX_Users_EmailNormalized' AND object_id = OBJECT_ID('dbo.Users'))
    CREATE NONCLUSTERED INDEX IX_Users_EmailNormalized
    ON dbo.Users(EmailNormalized)
    INCLUDE (UserId, PasswordHash, Salt, RoleId, Status, ThreatScore, IsSystemAccount);

-- 2. Index on LoginAttempts (UserId, Timestamp DESC for brute-force & threat detection)
IF NOT EXISTS (SELECT * FROM sys.indexes WHERE name = 'IX_LoginAttempts_User_Timestamp' AND object_id = OBJECT_ID('dbo.LoginAttempts'))
    CREATE NONCLUSTERED INDEX IX_LoginAttempts_User_Timestamp
    ON dbo.LoginAttempts(UserId, Timestamp DESC)
    INCLUDE (Success, Email, DeviceName, IpAddress);

-- 3. Index on AuditLog (Timestamp DESC for verification and chronological review)
IF NOT EXISTS (SELECT * FROM sys.indexes WHERE name = 'IX_AuditLog_Timestamp' AND object_id = OBJECT_ID('dbo.AuditLog'))
    CREATE NONCLUSTERED INDEX IX_AuditLog_Timestamp
    ON dbo.AuditLog(Timestamp DESC)
    INCLUDE (UserId, Action, Resource, Result, IsOverride);

-- 4. Index on Files (VaultId for vault contents retrieval)
IF NOT EXISTS (SELECT * FROM sys.indexes WHERE name = 'IX_Files_VaultId' AND object_id = OBJECT_ID('dbo.Files'))
    CREATE NONCLUSTERED INDEX IX_Files_VaultId
    ON dbo.Files(VaultId, Status)
    INCLUDE (FileName, StoredFileName, StoredPath, Extension, SizeBytes, UploadedBy, UploadedAt, FileHash);

-- 5. Index on ThreatEvents (UserId, CreatedAt DESC for rapid score computation)
IF NOT EXISTS (SELECT * FROM sys.indexes WHERE name = 'IX_ThreatEvents_User_Created' AND object_id = OBJECT_ID('dbo.ThreatEvents'))
    CREATE NONCLUSTERED INDEX IX_ThreatEvents_User_Created
    ON dbo.ThreatEvents(UserId, CreatedAt DESC)
    INCLUDE (EventType, Points);

-- 6. Index on ShareLinks (ExpiresAt for fast expiration filtering)
IF NOT EXISTS (SELECT * FROM sys.indexes WHERE name = 'IX_ShareLinks_Expiry' AND object_id = OBJECT_ID('dbo.ShareLinks'))
    CREATE NONCLUSTERED INDEX IX_ShareLinks_Expiry
    ON dbo.ShareLinks(ExpiresAt, IsRevoked)
    INCLUDE (FileId, TokenHash, MaxViews, ViewsUsed);

-- 7. Index on OtpCodes (UserId, Purpose, IsUsed for active OTP lookup)
IF NOT EXISTS (SELECT * FROM sys.indexes WHERE name = 'IX_OtpCodes_User_Purpose' AND object_id = OBJECT_ID('dbo.OtpCodes'))
    CREATE NONCLUSTERED INDEX IX_OtpCodes_User_Purpose
    ON dbo.OtpCodes(UserId, Purpose, IsUsed)
    INCLUDE (CodeHash, Salt, ExpiresAt, Attempts);

-- 8. Index on UserSessions (UserId, IsRevoked for active session verification)
IF NOT EXISTS (SELECT * FROM sys.indexes WHERE name = 'IX_UserSessions_User' AND object_id = OBJECT_ID('dbo.UserSessions'))
    CREATE NONCLUSTERED INDEX IX_UserSessions_User
    ON dbo.UserSessions(UserId, IsRevoked)
    INCLUDE (SessionTokenHash, ExpiresAt, DeviceName);

PRINT 'All indexes created successfully.';
GO
