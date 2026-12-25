# Fortress — Secure Document Vault with Real-Time Threat Detection

A three-tier **Object-Oriented Programming (OOP) & Database Systems** project structured with strict physical separation between **Frontend**, **Backend (C# / .NET 8)**, and **Database (Microsoft SQL Server)**.

## Group Members
| Sr. | Name | Registration No. |
| --- | --- | --- |
| 1 | Amna Arhameen | 2026SDS-2 |
| 2 | Eman Javed | 2026SDS-32 |
| 3 | Zunaisha Tahir | 2026SDS-17 |
| 4 | Jaweria Sajid | 2026SDS-12 |

- **University:** University of Engineering and Technology (UET), Lahore
- **Course:** Object Oriented Programming (OOP) Lab — Instructor: Mr. Muhammad Osama Moazzam

---

## Project Description
Fortress is a role-based secure document vault with SHA-256 file integrity checks, tamper-evident SHA-256 audit hash-chaining, email OTP two-factor authentication, Top-Secret vault step-up verification, real-time threat scoring/auto-lockout, guest sharing links, and protected Super User System ID governance.

## OOP Architecture & Core Concepts
- **Abstraction & Inheritance:** `abstract class User` (`SuperUser`, `SecurityAdmin`, `VaultManager`, `Member`, `Guest`, `Auditor`), `abstract class BaseRepository`, domain exceptions deriving from `FortressException`, and interfaces (`IUserPrincipal`, `IFileService`, `IAccessGuard`, `IAuditLogger`, `IOtpService`, `IEmailSender`, `IThreatEngine`).
- **Polymorphism (`virtual` / `override`):** Role subclasses override `GetDashboard()`, `GetAllowedMenus()`, and `CanPerformSensitiveAction()`.
- **Encapsulation & Composition:** Private repository/guard fields injected via constructors across `Backend/Modules/Module01`–`Module17` and `Backend/Fortress.Services`.

## Repository Structure
- **`Frontend/`** — HTML5, CSS3, and Vanilla JavaScript (`index.html`, `pages/`, `css/`, `js/`)
- **`Backend/`** — C# / .NET 8 ASP.NET Core Web API (`Fortress.sln`, `Shared/`, `Fortress.Core/`, `Fortress.Data/`, `Modules/Module01`–`Module17/`, `Fortress.Services/`, `Fortress.Api/`, `Fortress.Tests/`)
- **`Database/`** — SQL Server scripts separated into `Scripts/`, `Tables/`, `StoredProcedures/`, `Views/`, `Triggers/`, `SeedData/`, `Migrations/`, and `ERD/`
- **`Documentation/`** — Architecture, API reference, implementation guide, and module documentation

---

## Tools & Versions Required
- **.NET SDK:** .NET 8.0 SDK (or .NET 10 SDK targeting `net8.0`)
- **Database:** Microsoft SQL Server Express (`.\SQLEXPRESS`), `sqlcmd` / SSMS
- **Frontend Server:** Visual Studio Code with **Live Server** (or any static HTTP server on port `5500`)
- **Version Control:** Git

---

## Exact Fresh Clone, Build & Run Steps (Live Demo)

### 1. Clone the Repository
```bash
git clone https://github.com/EmanJanjua/Fortress-A-Secure-Document-Vault-with-Real-Time-Threat-Detection.git
cd Fortress-A-Secure-Document-Vault-with-Real-Time-Threat-Detection
```

### 2. Set Up SQL Server Database (`FortressDB`)
Open terminal inside `Database\Scripts` and execute `RunAll.sql` (creates `FortressDB`, all 18 tables, stored procedures, views, triggers, seed data, and Migration `004` security constraints/principals):
```bash
cd Database\Scripts
sqlcmd -S ".\SQLEXPRESS" -E -C -I -b -i "RunAll.sql"
cd ..\..
```
*(If `FortressDB` already exists on the machine from an older commit, run `Database/Migrations/003_SuperUserSystemIdAndApprovalWorkflow.sql`, `Database/Migrations/004_ApprovalPasswordSetupAndSuperUserReplacement.sql`, `Database/StoredProcedures/01_UserAndRoleProcedures.sql`, and `Database/Triggers/01_TR_ProtectSuperUser.sql` in order instead.)*

### 3. Restore, Build, Test & Run the Backend API (C# / .NET)
```bash
dotnet restore Backend\Fortress.sln
dotnet build Backend\Fortress.sln
dotnet test Backend\Fortress.sln
dotnet run --project Backend\Fortress.Api --urls http://127.0.0.1:5199
```
Keep this terminal open (`Now listening on: http://127.0.0.1:5199`).
- When no `.env` Gmail SMTP config is present, `Email:EnableConsoleFallback` is `true` in `Backend/Fortress.Api/appsettings.json` (`Development`), so OTP verification codes print directly in this terminal.

### 4. Run the Frontend
1. Open the cloned repository folder in **VS Code**.
2. Right-click `Frontend/index.html` → **Open with Live Server** (opens at `http://127.0.0.1:5500/Frontend/index.html` or `http://127.0.0.1:5500/index.html`).
3. `Frontend/js/api.js` automatically connects port `5500` to `http://127.0.0.1:5199/api`.

### 5. Initial Login for Demo
- **Super User Sign-In (`pages/auth/superuser-login.html`):**
  - **System ID:** `SYS-ADMIN-001`
  - **Temporary Initial Password:** `Admin@Fortress2026!` *(prompts to set a new permanent password on first login)*
- **Regular User Registration (`pages/auth/register.html`):**
  1. Register with Full Name + Email → verify the 6-digit OTP (from Gmail or Backend console log).
  2. Sign in as Super User (`Users & Roles`), approve the pending user, and assign a role (`Security Admin`, `Vault Manager`, `Member`, `Guest`, or `Auditor`).
  3. Return to the registration/login screen to set the user's permanent password and enter their role-specific dashboard.
