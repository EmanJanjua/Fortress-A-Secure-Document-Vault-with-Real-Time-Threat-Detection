# Module 05 Documentation — Access Control (`AccessGuard`)

- **Backend File:** `Backend/Modules/Module05_AccessControl/Module05_AccessControl.cs`
- **Frontend Pages Enforced:** Every authenticated route (`Frontend/js/auth.js` menu visibility is UI-only; `AccessGuard` enforces real server-side authorization on all API routes)
- **Database Scripts Used:**
  - Tables: `Database/Tables/04_RolePermissions.sql`, `Database/Tables/06_VaultAccess.sql`, `Database/Tables/15_UserSessions.sql`, `Database/Tables/16_AuditLog.sql`
  - Stored Procedures: `Database/StoredProcedures/01_UserAndRoleProcedures.sql` (`dbo.sp_GetUserPermissions`)

Refer to [Module 05 README.md](../../Backend/Modules/Module05_AccessControl/README.md) for the 9-stage authorization pipeline summary.
