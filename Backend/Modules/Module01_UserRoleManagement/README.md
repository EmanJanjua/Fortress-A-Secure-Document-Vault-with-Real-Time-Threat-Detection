# Module 01 – User & Role Management

## 1. Module Number and Name
**Module 01:** `Module01_UserRoleManagement` (single-file OOP module: `Module01_UserRoleManagement.cs`)

## 2. Purpose and Functionality
Provides centralized identity lifecycle management, Object-Oriented role polymorphism across all 6 Fortress user roles, RBAC permission retrieval, user creation/updates, self-profile editing, and administrative account locking/unlocking with Super User safeguards.

## 3. Contents of `Module01_UserRoleManagement.cs`
1. **Domain Models:** `User` (abstract), `SuperUser`, `SecurityAdmin`, `VaultManager`, `Member`, `Guest`, `Auditor`, `Role`, `Permission`
2. **Factory:** `UserFactory`
3. **DTOs:** `CreateUserRequest`, `UpdateUserRequest`, `UpdateProfileRequest`, `LockUserRequest`, `UnlockUserRequest`, `UserResponse`, `RoleMatrixResponse`
4. **Interfaces:** `IUserRepository`, `IRoleRepository`, `IUserService`
5. **Repositories:** `UserRepository`, `RoleRepository`
6. **Service:** `UserService`
7. **Controllers:** `UsersController`, `RolesController`

## 4. Key OOP Concepts Demonstrated
- **Abstraction & Inheritance:** `User` is an `abstract` base class holding shared state and declaring abstract contracts `GetDashboard()` and `GetAllowedMenus()`.
- **Polymorphism:** `SuperUser`, `SecurityAdmin`, `VaultManager`, `Member`, `Guest`, and `Auditor` override `GetDashboard()`, `GetAllowedMenus()`, and `CanPerformSensitiveAction()`.
- **Factory Pattern:** `UserFactory.CreateUser(...)` instantiates the matching subclass based on `RoleId`.
- **Dependency Inversion:** `UserService` depends only on interfaces (`IUserRepository`, `IRoleRepository`, `IAccessGuard`, `IOtpService`, `IUserSessionRevoker`, `IAuditLogger`).

## 5. Database Tables & Stored Procedures Used
- `dbo.Users`, `dbo.Roles`, `dbo.Permissions`, `dbo.RolePermissions`, `dbo.LoginAttempts`
- `dbo.sp_GetUserPermissions`, `dbo.TR_ProtectSuperUser`

## 6. Testing
Run `dotnet test Backend\Fortress.sln` (`Module01_UserRoleManagementTests`).
