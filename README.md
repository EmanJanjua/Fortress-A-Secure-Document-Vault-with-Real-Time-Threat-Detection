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

### 1. Clone & Open the Repository
```powershell
git clone https://github.com/EmanJanjua/Fortress-A-Secure-Document-Vault-with-Real-Time-Threat-Detection.git
cd Fortress-A-Secure-Document-Vault-with-Real-Time-Threat-Detection
```
Open the cloned `Fortress-A-Secure-Document-Vault-with-Real-Time-Threat-Detection` folder in **VS Code** (`File → Open Folder...`), then open VS Code Terminal (**`` Ctrl + ` ``**).

### 2. Configure Gmail SMTP (`.env` for Real OTP Emails)
**Why `.env` is not visible on GitHub and must be created manually:**  
As a security best practice, real Gmail credentials and 16-character Google App Passwords must never be committed to public version control (and GitHub secret protection blocks exposed credentials). Because `.gitignore` excludes `.env`, the file does not appear in a fresh `git clone` and must be created manually once on the demo machine to enable real Gmail delivery:

1. In VS Code Explorer, create a file named **`.env`** in the **repository root** (same level as `README.md`).
2. Paste your SMTP credentials and press **`Ctrl + S`** to save:
   ```env
   Smtp__FromEmail=<your-gmail-address>
   Smtp__Password=<your-16-char-google-app-password>
   Email__EnableConsoleFallback=false
   ```
*(If `.env` is omitted, `Email:EnableConsoleFallback=true` in `Backend/Fortress.Api/appsettings.json` automatically prints OTP codes in the Backend terminal during Development demos.)*

### 3. Set Up SQL Server Database (`FortressDB`)
In the VS Code Terminal (at the repository root), run:
```powershell
cd Database\Scripts
sqlcmd -S ".\SQLEXPRESS" -E -C -I -b -i "RunAll.sql"
cd ..\..
```
*(If `FortressDB` already exists on the machine from an older commit, run `Database/Migrations/003_SuperUserSystemIdAndApprovalWorkflow.sql`, `Database/Migrations/004_ApprovalPasswordSetupAndSuperUserReplacement.sql`, `Database/StoredProcedures/01_UserAndRoleProcedures.sql`, and `Database/Triggers/01_TR_ProtectSuperUser.sql` in order instead.)*

### 4. Restore, Build, Test & Run the Backend API (C# / .NET)
In the same VS Code Terminal, run:
```powershell
dotnet restore Backend\Fortress.sln
dotnet build Backend\Fortress.sln
dotnet test Backend\Fortress.sln
dotnet run --project Backend\Fortress.Api --urls http://127.0.0.1:5199
```
Wait for `Now listening on: http://127.0.0.1:5199` and **keep this terminal open**.

### 5. Run the Frontend (`http://127.0.0.1:5500`)
1. In VS Code Explorer, expand `Frontend/`.
2. Right-click **`Frontend/index.html`** → **Open with Live Server** (opens at `http://127.0.0.1:5500/Frontend/index.html`).
   - *(Alternative if Live Server is unavailable: open a second terminal and run `python -m http.server 5500 --directory Frontend`, then open `http://127.0.0.1:5500/index.html`.)*
3. `Frontend/js/api.js` automatically connects port `5500` to `http://127.0.0.1:5199/api`.

### 6. Initial Login for Demo
- **Super User Sign-In (`pages/auth/superuser-login.html`):**
  - **System ID:** `SYS-ADMIN-001`
  - **Temporary Initial Password:** `Admin@Fortress2026!` *(prompts to set a new permanent password on first login)*
- **Regular User Registration (`pages/auth/register.html`):**
  1. Register with Full Name + Email → verify the 6-digit OTP (from Gmail or Backend console log).
  2. Sign in as Super User (`Users & Roles`), approve the pending user, and assign a role (`Security Admin`, `Vault Manager`, `Member`, `Guest`, or `Auditor`).
  3. Return to the registration/login screen to set the user's permanent password and enter their role-specific dashboard.
