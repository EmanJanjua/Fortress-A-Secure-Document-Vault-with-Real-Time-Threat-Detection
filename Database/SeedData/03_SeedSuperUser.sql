-- ============================================================================
-- SEED 03: Bootstrap Super User Account
-- MODULE: Module01_UserRoleManagement
-- Default Email:    admin@fortress.local
-- Default Password: Admin@Fortress2026!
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
