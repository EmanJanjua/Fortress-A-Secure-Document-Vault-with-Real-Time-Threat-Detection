-- ============================================================================
-- SEED 03: Bootstrap Super User Account
-- MODULE: Module01_UserRoleManagement
-- Default SystemId: SYS-ADMIN-001
-- Default Email:    admin@fortress.local
-- Default Password: Admin@Fortress2026! (MustChangePassword = 1 on first login)
-- ============================================================================

USE FortressDB;
GO

SET NOCOUNT ON;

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
        SystemId,
        MustChangePassword,
        CreatedAt
    )
    VALUES
    (
        'Super User Admin',
        'admin@fortress.local',
        'ADMIN@FORTRESS.LOCAL',
        0x1990728FD8FECBEB23C2FC50DA5D05D3CB45264C9E382B7F9FB2F635877600AC780247448211350BAFA8BC591A88B9CDA78BCD78D1DF704774A9EBB3F8F61179,
        0x0102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F20,
        @SuperUserRoleId,
        'Active',
        NULL,
        0,
        1,
        'SYS-ADMIN-001',
        1,
        SYSUTCDATETIME()
    );
    PRINT 'Initial Super User (admin@fortress.local) seeded successfully.';
END
ELSE
BEGIN
    PRINT 'Super User already exists.';
END
GO
