# Fortress ERD Reference

- **Visual Diagram:** [Fortress_ERD.png](./Fortress_ERD.png)
- **Canonical Baseline:** `18` tables aligned across `Database/Tables/01_Roles.sql` .. `18_SystemSettings.sql` (incorporating additive security columns from Locked Schema Decisions 1–4).

## Entity Relationship Summary
1. `Roles` (1) ─── (N) `Users`
2. `Roles` (N) ─── `RolePermissions` ─── (N) `Permissions`
3. `Users` (1) ─── (N) `Vaults` (`OwnerId`)
4. `Vaults` (N) ─── `VaultAccess` ─── (N) `Users` (`UserId`, `GrantedBy`)
5. `Vaults` (1) ─── (N) `Files` ─── (1) `Users` (`UploadedBy`)
6. `Files` (1) ─── (N) `FileVersions` ─── (1) `Users` (`UploadedBy`)
7. `Files` (1) ─── (N) `ShareLinks` ─── (1) `Users` (`CreatedBy`)
8. `ShareLinks` (1) ─── (N) `GuestInvitations` ─── (0..1) `Users` (`GuestUserId`)
9. `Users` (1) ─── (N) `OtpCodes`
10. `Users` (0..1) ─── (N) `LoginAttempts`
11. `Users` (1) ─── (N) `ThreatEvents` ─── (N) `ThreatRules`
12. `Users` (1) ─── (N) `UserSessions` ─── (0..1) `Vaults` (`TopSecretVaultId`)
13. `Users` (0..1) ─── (N) `AuditLog` (hash-chained via `PrevHash` / `EntryHash`)
14. `Users` (0..1) ─── (N) `EmailNotifications`
15. `SystemSettings` (standalone key-value security policy configuration)
