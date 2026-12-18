# Fortress Backend (`C# 12` / `.NET 8` / `ADO.NET`)

All C# and .NET Web API source code lives strictly inside `Backend/`. SQL Server schemas, stored procedures, triggers, views, and seed scripts live separately inside `../Database/`.

## Architecture & Projects (`Fortress.sln`)
- `Shared/` (`Fortress.Shared.csproj`) — Shared domain contracts (`IUserPrincipal`, `IAccessGuard`, `IOtpService`, `IThreatEngine`, `IAuditLogger`, `IUserSessionRevoker`, `ITopSecretSession`, `ITopSecretSessionManager`, `IShareLinkCheck`), base ADO.NET repository (`BaseRepository`, `DatabaseConnection`), `[RequireAuth]` filter, enums, constants, exceptions, `FileVersion`, and `CryptoHelper`
- `Modules/` (`Fortress.Modules.csproj`) — All 17 clean basic-OOP modules (`Module01` through `Module17`):
  - `Module01_UserRoleManagement/Module01_UserRoleManagement.cs` — User inheritance hierarchy, Role Matrix, Admin unlock/reset, and Users API
  - `Module02_Authentication/Module02_Authentication.cs` — Registration validation, sign-in account state checks, PBKDF2 password verification, and role dashboard routing
  - `Module03_OTPVerification/Module03_OTPVerification.cs` — 6-digit OTP generation/hashing, eligibility rules, cooldowns, and constant-time verification
  - `Module04_PasswordReset/Module04_PasswordReset.cs` — Self-service password policy checks and salted PBKDF2 hash generation
  - `Module05_AccessControl/Module05_AccessControl.cs` — Dual RBAC + Vault permission + Top Secret step-up access guard
  - `Module06_VaultManagement/Module06_VaultManagement.cs` — Vault CRUD, classification rules, Top Secret step-up grants, and per-user vault permissions
  - `Module07_FileManagement/Module07_FileManagement.cs` — Encrypted/hashed local vault file upload, download, metadata, and file API
  - `Module08_FileVersioning/Module08_FileVersioning.cs` — Version sequence calculation, version lookup, SHA-256 stream integrity checks, and version history summaries
  - `Module09_SecureFileSharing/Module09_SecureFileSharing.cs` — Temporary share token pair generation, bounds validation, and share status evaluation
  - `Module10_GuestManagement/Module10_GuestManagement.cs` — Guest account expiry calculation and overdue guest auto-expiration
  - `Module11_ThreatDetection/Module11_ThreatDetection.cs` — Unusual hour login detection, excess download burst checks, and unrecognized device checks
  - `Module12_ThreatScoring/Module12_ThreatScoring.cs` — ThreatScore clamping, decay reduction, Normal/Suspicious/Critical classification, and auto-lock trigger rules
  - `Module13_AuditLogging/Module13_AuditLogging.cs` — Audit action normalization, enum validation, and CSV export generation
  - `Module14_AuditHashChain/Module14_AuditHashChain.cs` — SHA-256 tamper-evident hash chaining (`GENESIS` anchor -> `PreviousHash -> CurrentHash`)
  - `Module15_Notifications/Module15_Notifications.cs` — OTP email and Super User lockout alert message formatting for Gmail SMTP
  - `Module16_DashboardAnalytics/Module16_DashboardAnalytics.cs` — Failed login counts, peak suspicious day lookup, and threat analytics CSV export
  - `Module17_SystemConfiguration/Module17_SystemConfiguration.cs` — Positive integer configuration parsing and `SystemSettings` validation
- `Fortress.Api/` — ASP.NET Core Web API host (`Program.cs`, controllers, `ThreatDecayHostedService`, `appsettings.json`)
- `Fortress.Core/`, `Fortress.Data/`, `Fortress.Services/` — Core interfaces/models, ADO.NET repositories, and service orchestration wired to the 17 modules
- `Fortress.Tests/` — xUnit test suites (`Module01_UserRoleManagementTests.cs`, `Module05_06_07_Tests.cs`, `Modules02_17Tests.cs`, + security/domain tests)

## Build & Test Commands
```powershell
dotnet build Backend\Fortress.sln
dotnet test Backend\Fortress.sln --no-build
```
