-- ============================================================================
-- MASTER RUNNER: RunAll.sql
-- HOW TO RUN (from the Database\Scripts folder):
--   sqlcmd -S ".\SQLEXPRESS" -E -C -I -b -i "RunAll.sql"
--
-- Runs every Database folder script in strict dependency order:
--   1. CreateDatabase
--   2. Tables (01..18 in topological Foreign Key order, with constraints & indexes)
--   3. StoredProcedures
--   4. Views
--   5. Triggers
--   6. SeedData
--   7. Migrations (004 approval setup, constraints & least-privilege principals)
-- ============================================================================

PRINT '=== [1/7] Creating Database ===';
:r .\01_CreateDatabase.sql

PRINT '=== [2/7] Creating Tables, Foreign Keys, Checks & Indexes ===';
:r ..\Tables\01_Roles.sql
:r ..\Tables\02_Permissions.sql
:r ..\Tables\03_Users.sql
:r ..\Tables\04_RolePermissions.sql
:r ..\Tables\05_Vaults.sql
:r ..\Tables\06_VaultAccess.sql
:r ..\Tables\07_Files.sql
:r ..\Tables\08_FileVersions.sql
:r ..\Tables\09_ShareLinks.sql
:r ..\Tables\10_GuestInvitations.sql
:r ..\Tables\11_OtpCodes.sql
:r ..\Tables\12_LoginAttempts.sql
:r ..\Tables\13_ThreatRules.sql
:r ..\Tables\14_ThreatEvents.sql
:r ..\Tables\15_UserSessions.sql
:r ..\Tables\16_AuditLog.sql
:r ..\Tables\17_EmailNotifications.sql
:r ..\Tables\18_SystemSettings.sql

PRINT '=== [3/7] Creating Stored Procedures ===';
:r ..\StoredProcedures\01_UserAndRoleProcedures.sql
:r ..\StoredProcedures\02_OtpProcedures.sql
:r ..\StoredProcedures\03_VaultAndFileProcedures.sql
:r ..\StoredProcedures\04_ThreatProcedures.sql

PRINT '=== [4/7] Creating Views ===';
:r ..\Views\01_ThreatAndAuditViews.sql
:r ..\Views\02_VaultAndShareViews.sql

PRINT '=== [5/7] Creating Security Triggers ===';
:r ..\Triggers\01_TR_ProtectSuperUser.sql
:r ..\Triggers\02_TR_ProtectAuditLog.sql
:r ..\Triggers\03_TR_EnforceThreatLockout.sql

PRINT '=== [6/7] Applying Seed Data ===';
:r ..\SeedData\01_SeedRolesAndPermissions.sql
:r ..\SeedData\02_SeedThreatRulesAndSettings.sql
:r ..\SeedData\03_SeedSuperUser.sql

PRINT '=== [7/7] Applying Migration 004 (Constraints & Least-Privilege Principals) ===';
:r ..\Migrations\004_ApprovalPasswordSetupAndSuperUserReplacement.sql

PRINT '=== FortressDB setup completed successfully! ===';
GO
