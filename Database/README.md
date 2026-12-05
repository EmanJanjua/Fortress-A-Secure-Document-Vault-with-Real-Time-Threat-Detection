# Fortress Database (SQL Server)

All SQL Server artifacts live strictly inside `Database/` and are physically separate from `Backend/` and `Frontend/`.

## Folder Structure
- `Scripts/` — `01_CreateDatabase.sql` and master runner `RunAll.sql`
- `Tables/` — `01_Roles.sql` through `18_SystemSettings.sql` (each table's `CREATE TABLE`, FKs, checks, and indexes in dependency order)
- `StoredProcedures/` — transactional procedures grouped by module (`01_UserAndRoleProcedures.sql` .. `04_ThreatProcedures.sql`)
- `Views/` — security and reporting views (`vw_ThreatDashboard`, `vw_AuditorLog`, `vw_VaultActivity`, `vw_ActiveShareLinks`)
- `Triggers/` — `TR_ProtectSuperUser`, `TR_ProtectAuditLog`, `TR_EnforceThreatLockout`
- `SeedData/` — initial Roles (`6`), Permissions (`13`), RolePermissions (`33`), ThreatRules (`7`), SystemSettings (`8`), and bootstrap Super User (`admin@fortress.local`)
- `Migrations/` — `001_ApplyLockedSchemaUpdates.sql` (idempotent additive upgrade for pre-existing databases)
- `ERD/` — Entity Relationship Diagram and table relationship summary

## Quick Setup (`sqlcmd`)
```powershell
cd Database\Scripts
sqlcmd -S ".\SQLEXPRESS" -E -C -b -i "RunAll.sql"
```
