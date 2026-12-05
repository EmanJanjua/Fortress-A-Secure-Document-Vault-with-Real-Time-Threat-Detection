# Fortress Backend (`C# 12` / `.NET 8` / `ADO.NET`)

All C# and .NET Web API source code lives strictly inside `Backend/`. SQL Server schemas, stored procedures, triggers, views, and seed scripts live separately inside `../Database/`.

## Architecture & Projects (`Fortress.sln`)
- `Shared/` (`Fortress.Shared.csproj`) — Shared domain contracts (`IUserPrincipal`, `IAccessGuard`, `IOtpService`, `IThreatEngine`, `IAuditLogger`, `IUserSessionRevoker`, `ITopSecretSession`, `ITopSecretSessionManager`, `IShareLinkCheck`), base ADO.NET repository (`BaseRepository`, `DatabaseConnection`), `[RequireAuth]` filter, enums, constants, exceptions, `FileVersion`, and `CryptoHelper`
- `Modules/` (`Fortress.Modules.csproj`) — Clean single-file OOP modules:
  - `Module01_UserRoleManagement/Module01_UserRoleManagement.cs` (**Implemented & Verified**)
  - `Module05_AccessControl/Module05_AccessControl.cs` (**Implemented & Verified**)
  - `Module06_VaultManagement/Module06_VaultManagement.cs` (**Implemented & Verified**)
  - `Module07_FileManagement/Module07_FileManagement.cs` (**Implemented & Verified**)
- `Fortress.Api/` — ASP.NET Core Web API host (`Program.cs`, middleware, `appsettings.json`)
- `Fortress.Core/`, `Fortress.Data/`, `Fortress.Services/` — transitional slice layers preserved until remaining modules migrate into `Modules/`
- `Fortress.Tests/` — xUnit test suites (`Module01_UserRoleManagementTests.cs`, `Module05_06_07_Tests.cs`, + security/domain tests)

## Build & Test Commands
```powershell
dotnet build Backend\Fortress.sln
dotnet test Backend\Fortress.sln --no-build
```
