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

Run each command **one at a time** (copy each single-line block on GitHub and press **Enter**).  
> **Important:** Do **not** run `git clone` inside `C:\WINDOWS` (Windows blocks folder creation there with `Permission denied`). Create `C:\Fortress_Demo` first so you always know the exact folder location: **`This PC → Local Disk (C:) → Fortress_Demo`**.

### 1. Create Demo Folder & Clone From GitHub
Open **Windows PowerShell** and run one line at a time:

1. Create a clean folder on `C:`:
   ```powershell
   mkdir C:\Fortress_Demo -Force
   ```
2. Move into that folder:
   ```powershell
   cd C:\Fortress_Demo
   ```
3. Clone the repository (downloads into `C:\Fortress_Demo\Fortress-A-Secure-Document-Vault-with-Real-Time-Threat-Detection`):
   ```powershell
   git clone https://github.com/EmanJanjua/Fortress-A-Secure-Document-Vault-with-Real-Time-Threat-Detection.git
   ```
4. Enter the cloned project folder:
   ```powershell
   cd Fortress-A-Secure-Document-Vault-with-Real-Time-Threat-Detection
   ```
5. Check the exact folder path (or open it in File Explorer / VS Code):
   ```powershell
   pwd
   ```
   ```powershell
   explorer .
   ```
   Now open **VS Code** → **File → Open Folder...** → select **`This PC → Local Disk (C:) → Fortress_Demo → Fortress-A-Secure-Document-Vault-with-Real-Time-Threat-Detection`** → **Select Folder**, then open VS Code Terminal (**`` Ctrl + ` ``**).

---

### 2. Configure Gmail SMTP (`.env` for Real OTP Emails)
**Why `.env` is not shown on GitHub and must be created manually:**  
Real Gmail credentials and 16-character Google App Passwords must never be committed to public version control (and GitHub secret scanning blocks exposed credentials). Because `.gitignore` excludes `.env`, it does not come with `git clone` and must be created once inside the cloned root folder to send real Gmail emails:

1. In VS Code's left **Explorer** sidebar, click the empty space next to **`README.md`** (or click the **New File** icon at the top of Explorer), type **`.env`**, and press **Enter**.  
   *(Exact path: `C:\Fortress_Demo\Fortress-A-Secure-Document-Vault-with-Real-Time-Threat-Detection\.env`)*
2. Paste your SMTP credentials and press **`Ctrl + S`** to save:
   ```env
   Smtp__FromEmail=<your-gmail-address>
   Smtp__Password=<your-16-char-google-app-password>
   Email__EnableConsoleFallback=false
   ```
*(If `.env` is omitted, `Email:EnableConsoleFallback=true` in `Backend/Fortress.Api/appsettings.json` prints OTP codes directly inside the Backend terminal during Development demos.)*

---

### 3. Set Up SQL Server Database (`FortressDB`)
In VS Code Terminal (verify the prompt starts with `PS C:\Fortress_Demo\Fortress-A-Secure-Document-Vault-with-Real-Time-Threat-Detection>`), run one line at a time:

1. Enter `Database\Scripts`:
   ```powershell
   cd Database\Scripts
   ```
2. Run the master setup script (creates `FortressDB`, 18 tables, stored procedures, views, triggers, seed data, and Migration `004`):
   ```powershell
   sqlcmd -S ".\SQLEXPRESS" -E -C -I -b -i "RunAll.sql"
   ```
3. Return to the project root folder:
   ```powershell
   cd ..\..
   ```
*(If `FortressDB` already exists on the machine from an older commit, execute `Database/Migrations/003_SuperUserSystemIdAndApprovalWorkflow.sql`, `Database/Migrations/004_ApprovalPasswordSetupAndSuperUserReplacement.sql`, `Database/StoredProcedures/01_UserAndRoleProcedures.sql`, and `Database/Triggers/01_TR_ProtectSuperUser.sql` in SSMS or `sqlcmd -I` instead.)*

---

### 4. Restore, Build, Test & Start the Backend API (`http://127.0.0.1:5199`)
Run one line at a time at the project root:

1. Restore NuGet packages:
   ```powershell
   dotnet restore Backend\Fortress.sln
   ```
2. Build the complete .NET solution:
   ```powershell
   dotnet build Backend\Fortress.sln
   ```
3. Run automated unit & integration tests (optional verification):
   ```powershell
   dotnet test Backend\Fortress.sln
   ```
4. Start the Backend API (**keep this terminal window open** until demo ends):
   ```powershell
   dotnet run --project Backend\Fortress.Api --urls http://127.0.0.1:5199
   ```
   Wait until it displays: `Now listening on: http://127.0.0.1:5199`.

---

### 5. Launch the Frontend (`http://127.0.0.1:5500`)
1. In VS Code Explorer, expand **`Frontend/`**.
2. Right-click **`Frontend/index.html`** → **Open with Live Server** (opens `http://127.0.0.1:5500/Frontend/index.html`).
3. *(Alternative if Live Server extension is not installed: click **`+`** in VS Code Terminal to open a second terminal and run the command below, then open `http://127.0.0.1:5500/index.html` in Chrome/Edge.)*
   ```powershell
   python -m http.server 5500 --directory Frontend
   ```
4. `Frontend/js/api.js` automatically connects port `5500` to `http://127.0.0.1:5199/api`.

---

### 6. Initial Login for Demo
- **Super User Sign-In (`pages/auth/superuser-login.html`):**
  - **System ID:** `SYS-ADMIN-001` *(fresh database)*
  - **Temporary Initial Password:** `Admin@Fortress2026!` *(prompts to set a new permanent password on first login)*
- **Regular User Registration (`pages/auth/register.html`):**
  1. Register with Full Name + Email → verify the 6-digit OTP (from Gmail inbox or Backend console log).
  2. Sign in as Super User (`Users & Roles`), approve the pending account, and assign a role (`Security Admin`, `Vault Manager`, `Member`, `Guest`, or `Auditor`).
  3. Return to the registration/login screen to set the user's permanent password and access their role-specific dashboard.

---

### 7. Optional: Delete Practice Demo Folder When Finished
Close VS Code first, then run in a normal PowerShell window:
```powershell
Stop-Process -Name "Fortress.Api" -Force -ErrorAction SilentlyContinue
```
```powershell
Remove-Item -LiteralPath "C:\Fortress_Demo" -Recurse -Force
```
