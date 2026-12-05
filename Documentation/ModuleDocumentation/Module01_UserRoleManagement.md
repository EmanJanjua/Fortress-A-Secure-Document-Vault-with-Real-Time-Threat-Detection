# Module 01 Documentation — User & Role Management

- **Backend File:** `Backend/Modules/Module01_UserRoleManagement/Module01_UserRoleManagement.cs`
- **Frontend Pages Connected:** `Frontend/pages/users/user-list.html`, `Frontend/pages/users/user-details.html`, `Frontend/pages/users/role-permissions.html` (`Frontend/js/modules/users.js`)
- **Database Scripts Used:**
  - Tables: `Database/Tables/01_Roles.sql`, `02_Permissions.sql`, `03_Users.sql`, `04_RolePermissions.sql`, `12_LoginAttempts.sql`
  - Stored Procedures: `Database/StoredProcedures/01_UserAndRoleProcedures.sql` (`sp_GetUserPermissions`, `sp_LockUser`, `sp_UnlockUser`, `sp_RegisterUser`)
  - Triggers: `Database/Triggers/01_TR_ProtectSuperUser.sql`
  - Seed Data: `Database/SeedData/01_SeedRolesAndPermissions.sql`, `03_SeedSuperUser.sql`

Refer to [Module 01 README.md](../../Backend/Modules/Module01_UserRoleManagement/README.md) for detailed class explanations and endpoints.
