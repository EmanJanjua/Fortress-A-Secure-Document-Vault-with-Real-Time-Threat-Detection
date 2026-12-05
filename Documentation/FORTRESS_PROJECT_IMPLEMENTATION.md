# FORTRESS – Project Implementation Guide

**Project Title:** Fortress – A Secure Document Vault with Real-Time Threat Detection  
**Document Purpose:** Canonical engineering, architecture, database, frontend, backend, and collaboration specification for the team working inside the `Fortress-A-Secure-Document-Vault-with-Real-Time-Threat-Detection` repository.  
**Repository:** `c:\Users\DELL\Desktop\fotressdesktopapplication\Fortress-A-Secure-Document-Vault-with-Real-Time-Threat-Detection` (`origin`: `https://github.com/EmanJanjua/Fortress-A-Secure-Document-Vault-with-Real-Time-Threat-Detection.git`, branch `main`)

> [!IMPORTANT]
> **Implementation Status Legend (Used Throughout This Document)**
> - **`IMPLEMENTED (Cloned Repo)`**: Exists today inside `Fortress-A-Secure-Document-Vault-with-Real-Time-Threat-Detection` (`README.md`, `.gitignore`, this guide, and the 56-file `Frontend/` prototype).
> - **`REFERENCE ONLY (Old Project)`**: Exists inside `c:\Users\DELL\Desktop\fotress sem project` (C# `.NET 8` domain/data/service/WinForms prototype, SQL Server scripts `01`–`08`, and ERD scripts). Being migrated cleanly into `Database/` and `Backend/`.
> - **`PLANNED` / `PROPOSED`**: Target architecture/files/endpoints to be built in the cloned repository (`Fortress.Api`, Web API integration, missing repositories/controllers).
> - **`LOCKED`**: Architectural and schema decisions verified against actual code/SQL and formally locked for implementation (Section 9.4).

---

## Table of Contents

1. [Project Overview](#1-project-overview)
2. [Technology Stack](#2-technology-stack)
3. [Complete Repository Structure](#3-complete-repository-structure)
4. [Frontend Implementation Guide](#4-frontend-implementation-guide)
5. [Six User Roles and Permissions](#5-six-user-roles-and-permissions)
6. [Backend Architecture and Modules (17 Modules)](#6-backend-architecture-and-modules-17-modules)
7. [Database Design Specification (18 Tables)](#7-database-design-specification-18-tables)
8. [File Storage & Security](#8-file-storage--security)
9. [Security, Threat Detection & Locked Decisions](#9-security-threat-detection--locked-decisions)
10. [REST API Reference (`PLANNED`)](#10-rest-api-reference-planned)
11. [Frontend-to-Backend Integration Guide](#11-frontend-to-backend-integration-guide)
12. [Team Collaboration & GitHub Workflow](#12-team-collaboration--github-workflow)
13. [Module Ownership Matrix](#13-module-ownership-matrix)
14. [Build, Run & Testing Instructions](#14-build-run--testing-instructions)
15. [Final Consistency Checklist](#15-final-consistency-checklist)

---

## 1. Project Overview

### 1.1 Problem Statement
Organizations and teams sharing sensitive documents across multiple roles often rely on ad-hoc folders or unmonitored file-sharing links. Without centralized role-based access control, per-vault permissions, document versioning, step-up authentication for top-secret assets, real-time anomaly scoring, and tamper-evident audit logs, unauthorized downloads, brute-force attempts, and insider abuse go undetected.

### 1.2 Main Objectives
1. Enforce **Role-Based Access Control (RBAC)** across 6 distinct roles plus granular **per-vault ACLs** (`VaultAccess`).
2. Protect sensitive document storage with **OTP-verified workflows**, session tracking, and **step-up verification** for `Top Secret` vaults.
3. Preserve every document revision with **immutable file versioning** and **SHA-256 file integrity hashes**.
4. Support controlled external collaboration through **expiring share links** (view caps, download toggle, optional OTP) and **time-bounded guest invitations**.
5. Continuously evaluate risky behavior in real time via a **rule-based Threat Engine**, automatic score decay, threshold warnings, and **automatic account locking + session revocation**.
6. Maintain a **cryptographic SHA-256 hash-chained `AuditLog`** capable of detecting post-write tampering.

### 1.3 System Architecture & Communication Flow

```text
+-------------------------------------------------------------------------+
| CLIENT LAYER (IMPLEMENTED - Desktop-Style Web App)                      |
| HTML5 + CSS3 + Vanilla ES6 Modules (Frontend/)                          |
|   Pages (30 HTML) -> modules/*.js -> api.js -> HTTP/Fetch (PLANNED)     |
+------------------------------------+------------------------------------+
                                     | HTTPS / JSON + Multipart FormData
                                     v
+-------------------------------------------------------------------------+
| PRESENTATION / API LAYER (PLANNED - ASP.NET Core 8 Web API)             |
| Fortress.Api: Controllers, Auth/Session Middleware, AccessGuard Filter  |
+------------------------------------+------------------------------------+
                                     | C# Service Interfaces
                                     v
+-------------------------------------------------------------------------+
| BUSINESS & SECURITY LAYER (REFERENCE ONLY -> Migrate to Backend/)       |
| Fortress.Services: AuthenticationService, OtpService, AccessGuard,      |
| VaultService, FileService, ShareService, ThreatEngine,                  |
| ThreatDecayService, AuditLogger, SmtpEmailSender                        |
+-------------------+---------------------------------+-------------------+
                    | ADO.NET (Microsoft.Data.SqlClient)| System.IO / AES
                    v                                   v
+-----------------------------------+   +---------------------------------+
| DATABASE LAYER (REFERENCE SQL)    |   | FILE STORAGE (PLANNED Path)     |
| Microsoft SQL Server (FortressDB) |   | Vault Storage Root (gitignored) |
| 18 Normalized Tables, SPs, Views  |   | Versioned encrypted/hashed blobs|
+-----------------------------------+   +---------------------------------+
```

**Communication Rules:**
- Frontend **never** connects directly to SQL Server or reads server files.
- Currently, `Frontend/js/api.js` (`IMPLEMENTED (Cloned Repo)`) runs in Prototype Mode against `localStorage` (`Frontend/js/mock-data.js`).
- In Production Mode (`PLANNED`), `Frontend/js/api.js` will swap internal handlers for `fetch()` calls against `Fortress.Api`, without altering any `.html` markup or page modules.
- Backend database access uses **ADO.NET (`Microsoft.Data.SqlClient`)** exclusively—no Entity Framework or micro-ORMs.

---

## 2. Technology Stack

| Layer | Approved Technology | Current Repo Status | Notes / Constraints |
|---|---|---|---|
| **Frontend Markup & Styling** | HTML5, CSS3 | `IMPLEMENTED (Cloned Repo)` | Custom warm-beige / frost-blue / orange design system (`Frontend/css/theme.css`). Zero CSS frameworks (no Bootstrap, Tailwind). |
| **Frontend Logic** | Vanilla JavaScript (ES6+ Modules) | `IMPLEMENTED (Cloned Repo)` | Strict ES modules (`type="module"`). Zero JS frameworks (no React, Angular, Vue, Next.js, jQuery). |
| **Backend Language & Runtime** | C# 12, .NET 8 | `REFERENCE ONLY (Old Project)` | Target API project is `PLANNED`. *Workstation Note:* machine currently reports .NET SDK `10.0.401`, `Microsoft.NETCore.App 8.0.28`, and `Microsoft.AspNetCore.App 10.0.12` (no `AspNetCore.App 8.0.x` runtime; install .NET 8 Hosting Bundle or configure `RollForward=LatestMajor` when targeting `net8.0`). |
| **Backend Web Framework** | ASP.NET Core Web API (`Fortress.Api`) | `PLANNED` | Reference UI uses WinForms (`Fortress.App`), which is **not** the target delivery UI for this repo. |
| **Database Engine** | Microsoft SQL Server (`FortressDB`) | `REFERENCE ONLY (Old Project)` | Local instance `.\SQLEXPRESS` contains `FortressDB` from old project; scripts need migration & schema reconciliation. |
| **Data Access** | ADO.NET (`Microsoft.Data.SqlClient` `5.2.2`) | `REFERENCE ONLY (Old Project)` | Parameterized SQL & Stored Procedures via `DatabaseConnection` and `BaseRepository`. No Entity Framework. |
| **Testing** | xUnit (`2.9.2`) for backend; Node CLI test scripts for frontend | `REFERENCE ONLY` / `IMPLEMENTED` | Old repo uses `xunit 2.9.2`; frontend API/link checks verified via Node scripts. |
| **Tooling & SCM** | Visual Studio Code, Git, GitHub | `IMPLEMENTED` | Strictly coordinate edits on shared files (Section 12). |

---

## 3. Complete Repository Structure

### 3.1 Actual Contents of Cloned Repository (`IMPLEMENTED`)
Location: `c:\Users\DELL\Desktop\fotressdesktopapplication\Fortress-A-Secure-Document-Vault-with-Real-Time-Threat-Detection`

| Path | Tracked in Git? | Responsibility |
|---|---|---|
| `README.md` | Yes (`main`) | Repository title header (`# Fortress-A-Secure-Document-Vault-with-Real-Time-Threat-Detection`). |
| `Documentation/FORTRESS_PROJECT_IMPLEMENTATION.md` | New (this file) | Master engineering & team implementation guide. |
| `Frontend/index.html` | Untracked (new) | Desktop-style Welcome / Landing entry page with quick demo role switcher and navigation to Login/Register/Shared Access. |
| `Frontend/css/reset.css` | Untracked | Base CSS reset and box-sizing rules. |
| `Frontend/css/theme.css` | Untracked | Global CSS variables (warm beige, frost blue, orange palette, semantic statuses, shadows, radii, fonts). **Shared high-conflict file.** |
| `Frontend/css/layout.css` | Untracked | Desktop window shell, sidebar (`248px`), topbar (`64px`), workspace grid. |
| `Frontend/css/components.css` | Untracked | Buttons, cards, badges, toast/banners, modal shells, step-up prompts. |
| `Frontend/css/forms.css` | Untracked | Pale-blue inputs, validation error states, labels, OTP & search bars. |
| `Frontend/css/tables.css` | Untracked | Data tables, filter bars, pagination/empty states. |
| `Frontend/css/pages/auth.css` | Untracked | Centered desktop auth card layout for Welcome/Login/Register/OTP/Reset. |
| `Frontend/css/pages/dashboard.css` | Untracked | Role dashboard KPI grids and quick-action panels. |
| `Frontend/css/pages/settings.css` | Untracked | Split left-nav + settings cards layout aligned to visual reference. |
| `Frontend/js/app.js` | Untracked | Page bootstrapper (`data-page` dispatcher invoking the matching module initializer). |
| `Frontend/js/api.js` | Untracked | **Frontend API Service Layer.** Currently backed by `mock-data.js`; single replacement point for real ASP.NET Core `fetch()` calls. **Shared high-conflict file.** |
| `Frontend/js/auth.js` | Untracked | Client session helper (`sessionStorage`), route guard `requireAuth()`, `hasPermission()`, and `getAllowedMenusForRole()`. |
| `Frontend/js/mock-data.js` | Untracked | Deterministic localStorage database seed (users, 6 roles, vaults, files, versions, share links, guests, threat rules/events, audit chain, settings, notifications). |
| `Frontend/js/navigation.js` | Untracked | Renders role-aware desktop sidebar & topbar chrome. |
| `Frontend/js/router.js` | Untracked | Cross-folder relative URL resolver (`navigateTo`, `getRoleDashboardPath`). |
| `Frontend/js/ui.js` | Untracked | Shared DOM helpers, toasts, modal builder, badge/date/bytes formatters. |
| `Frontend/js/modules/auth-pages.js` | Untracked | Controllers for Welcome (`index.html`), Login, Register, OTP Verification, Password Reset. |
| `Frontend/js/modules/dashboards.js` | Untracked | Controllers for all 6 role-specific dashboards. |
| `Frontend/js/modules/users.js` | Untracked | Controllers for User List, User Details, Role Matrix, Create/Edit/Lock/Unlock actions. |
| `Frontend/js/modules/vaults.js` | Untracked | Controllers for Vault List, Vault Details, Vault Access (`CanView`, `CanDownload`, `CanUpload`, `CanShare`). |
| `Frontend/js/modules/files.js` | Untracked | Controllers for File Explorer, File Details, File Versions, Upload/Download/Delete/Top-Secret OTP prompt. |
| `Frontend/js/modules/sharing.js` | Untracked | Controllers for Share Links management and public Shared Access (`shared-access.html`). |
| `Frontend/js/modules/guests.js` | Untracked | Controllers for Guest Invitations (invite, resend/accept/revoke). |
| `Frontend/js/modules/security.js` | Untracked | Controllers for Threat Dashboard, Threat Events, Threat Rules, attack simulation demo. |
| `Frontend/js/modules/audit.js` | Untracked | Controllers for Audit Logs and Hash-Chain Verification (including tamper/restore demo). |
| `Frontend/js/modules/settings.js` | Untracked | Controllers for Notifications, User Profile, Active Sessions, and System Settings. |
| `Frontend/pages/**/*.html` | Untracked | **29 HTML subpages** across **10 domain folders** (`audit`, `auth`, `dashboards`, `files`, `guests`, `security`, `settings`, `sharing`, `users`, `vaults`), making **30 HTML screens total** with `Frontend/index.html` (see Section 4). |

### 3.2 Reference Backend & SQL Assets (`REFERENCE ONLY (Old Project)`)
Located outside the cloned repository at `c:\Users\DELL\Desktop\fotress sem project` (do **not** run production development directly there; migrate cleanly after team sign-off):
- `Fortress.sln` (`net8.0`)
- `Fortress.Core/`: `Enums/CoreEnums.cs`, `Exceptions/FortressExceptions.cs`, `Interfaces/IRepositories.cs`, `Interfaces/IServiceInterfaces.cs`, `Factories/UserFactory.cs`, `Helpers/CryptoHelper.cs`, `Models/Domain/DomainEntities.cs`, `Models/Domain/Users/User.cs`, `Models/Domain/Users/ConcreteUsers.cs`, `Models/DTOs/DashboardViewModel.cs`
- `Fortress.Data/`: `Connection/DatabaseConnection.cs`, `Repositories/BaseRepository.cs`, `UserRepository.cs`, `VaultRepository.cs`, `FileRepository.cs`, `OtpRepository.cs`, `ShareRepository.cs`, `ThreatRepository.cs`, `AuditRepository.cs`
- `Fortress.Services/`: `AccessControl/AccessGuard.cs`, `Audit/AuditLogger.cs`, `Authentication/AuthenticationService.cs`, `Authentication/SessionManager.cs`, `Email/SmtpEmailSender.cs`, `Files/FileService.cs`, `Otp/OtpService.cs`, `Sharing/ShareService.cs`, `Threat/ThreatEngine.cs`, `Threat/ThreatDecayService.cs`, `Vaults/VaultService.cs`
- `Fortress.App/`: WinForms host (`Program.cs`, `appsettings.json`, `MainDashboardForm.cs`) — replaced by `Frontend/` + `Fortress.Api` (`PLANNED`).
- `Database/Scripts/`: `01_CreateDatabase.sql` through `08_SeedData.sql`.
- ERD utilities: `build_erd.js`, `build_full_erd_with_crowfoot.js`, `Fortress_ERD.png`.

### 3.3 Proposed Target Structure Inside Cloned Repository (`PLANNED`)

```text
Fortress-A-Secure-Document-Vault-with-Real-Time-Threat-Detection/
├── .gitignore                        [IMPLEMENTED] Ignores bin/, obj/, .vs/, Storage/, secrets, local DBs
├── README.md                         [IMPLEMENTED]
├── Documentation/
│   └── FORTRESS_PROJECT_IMPLEMENTATION.md  [IMPLEMENTED]
├── Frontend/                         [IMPLEMENTED - 56 files]
│   ├── index.html
│   ├── css/                          (reset, theme, layout, components, forms, tables, pages/*)
│   ├── js/                           (app, api, auth, mock-data, navigation, router, ui, modules/*)
│   └── pages/                        (auth, dashboards, users, vaults, files, sharing, guests, security, audit, settings)
├── Database/                         [IMPLEMENTED - Cleanly separated SQL component]
│   ├── README.md
│   ├── Scripts/                      (01_CreateDatabase.sql + RunAll.sql master runner)
│   ├── Tables/                       (01_Roles.sql .. 18_SystemSettings.sql with FKs/Checks/Indexes)
│   ├── StoredProcedures/             (01_UserAndRoleProcedures.sql .. 04_ThreatProcedures.sql)
│   ├── Views/                        (01_ThreatAndAuditViews.sql, 02_VaultAndShareViews.sql)
│   ├── Triggers/                     (01_TR_ProtectSuperUser.sql .. 03_TR_EnforceThreatLockout.sql)
│   ├── SeedData/                     (01..03 seed scripts)
│   ├── Migrations/                   (001_ApplyLockedSchemaUpdates.sql)
│   └── ERD/                          (Fortress_ERD.png + README.md)
├── Backend/                          [MODULAR IN PROGRESS]
│   ├── Fortress.sln
│   ├── Shared/                       (Shared contracts, BaseRepository, Enums, Exceptions, RequireAuth)
│   ├── Modules/                      (Module01_UserRoleManagement implemented; Modules 02..17 module-by-module)
│   ├── Fortress.Core/, Fortress.Data/, Fortress.Services/   (Transitional slice layers)
│   ├── Fortress.Api/                 (ASP.NET Core host, Program.cs, Middleware, appsettings.json)
│   └── Fortress.Tests/               (xUnit unit & integration tests)
└── Storage/                          [PLANNED - gitignored local vault file root]
```

**High-Conflict Shared Files (Coordinate Before Editing):**
- `Frontend/css/theme.css`, `Frontend/js/api.js`, `Frontend/js/auth.js`, `Frontend/js/router.js`, `Frontend/js/mock-data.js`
- `Database/Scripts/02_CreateTables.sql`, `03_CreateConstraints.sql`, `08_SeedData.sql`
- `Backend/Fortress.sln`, `Fortress.Core/Interfaces/*`, `Fortress.Core/Enums/CoreEnums.cs`, `Fortress.Api/Program.cs`

---

## 4. Frontend Implementation Guide

### 4.1 Visual Theme & Design Tokens (`IMPLEMENTED` in `Frontend/css/theme.css`)
Fortress must strictly preserve a warm, high-craft desktop password/document vault aesthetic rather than a dark-mode neon cybersecurity dashboard:

| Token | Hex / Value | Usage |
|---|---|---|
| `--bg-app` / `--bg-app-alt` / `--bg-window-bar` | `#F5F0E6` / `#EDE6D8` / `#EFE9DC` | Warm beige main application canvas & desktop titlebar |
| `--panel-frost` / `--panel-frost-strong` | `#EBF5FC` / `#D9ECFA` | Frost light-blue sidebar, cards, edit panels |
| `--panel-white` / `--input-bg` | `#FCFBF8` / `#F4F9FD` | Inner containers & pale-blue input fields |
| `--border-frost` / `--border-subtle` | `#B8D9F0` / `#DFD8CA` | Thin `1px` panel and window borders |
| `--accent-orange` / `-hover` / `-active` | `#E86A24` / `#D15815` / `#B84A0F` | Primary CTAs, active nav highlights, step-up badges |
| `--btn-secondary` / `-hover` | `#52687D` / `#425568` | Muted slate-blue secondary actions |
| `--text-primary` / `--text-secondary` / `--text-muted` | `#2B3440` / `#64748B` / `#7C8B9B` | Soft charcoal headings/body and muted labels |
| Semantic Status (`success` / `warn` / `danger` / `info`) | `#1F7A4C` / `#9A5506` / `#B42318` / `#1E5F8A` | Soft pastel backgrounds (`#E3F5EC`, `#FEF3DC`, `#FDE8E8`, `#E0F0FB`) |
| Layout Metrics | `--sidebar-width: 248px`, `--header-height: 64px` | Fixed desktop sidebar, topbar, `Segoe UI` font stack |

### 4.2 Complete Screen Inventory (`30` HTML Screens — `IMPLEMENTED`)

> All `30` HTML files below already exist in `Frontend/` and talk to `Frontend/js/api.js`. Backend API endpoints listed are **`PLANNED`** targets (Section 10).

#### A. Entry, Authentication & Public Screens (`5` pages)

| Screen & File | Access | Main Components, Inputs & Validations | Buttons & Navigation | Planned API Endpoint & UI Behavior |
|---|---|---|---|---|
| **Welcome / Landing** (`Frontend/index.html`) | Public | Brand shell, quick role demo launcher, feature cards | Sign In -> `login.html`; Register -> `register.html`; Open Shared File -> `shared-access.html`; Role Preview -> auto-login (demo only) | None (redirects authenticated user to role dashboard) |
| **Login** (`pages/auth/login.html`) | Public | Email & password inputs, lockout/remaining-attempt alert; required non-empty email + password | Sign In, Forgot Password -> `password-reset.html`, Create Account -> `register.html` | `POST /api/auth/login` -> stores pending auth & routes to `otp-verification.html` (or directly sets session if OTP bypassed for dev; shows locked message on HTTP `423`/`403`) |
| **Register** (`pages/auth/register.html`) | Public | FullName, Email, Password, ConfirmPassword, Optional Guest Invite Token; email regex, min password policy, match check | Register Account -> `otp-verification.html`; Back to Login | `POST /api/auth/register` -> creates `PendingVerification` user & triggers `REGISTER` OTP |
| **OTP Verification** (`pages/auth/otp-verification.html`) | Pending Auth / User | 6-digit OTP input, countdown/purpose indicator (`LOGIN`, `REGISTER`), demo hint banner in prototype | Verify Code -> role dashboard or `login.html`; Resend Code | `POST /api/auth/verify-otp`, `POST /api/auth/otp/send` -> validates OTP hash, activates session or user account |
| **Password Reset** (`pages/auth/password-reset.html`) | Public | Step 1: Email input; Step 2: 6-digit `RESET` OTP + New Password + Confirm Password | Send Reset Code, Confirm Reset -> `login.html` | `POST /api/auth/password-reset/request`, `POST /api/auth/password-reset/confirm` -> invalidates old sessions & shows confirmation |

#### B. Six Role-Based Dashboards (`6` pages — `Frontend/pages/dashboards/`)

| Screen & File | Access | Key Widgets & Data | Buttons & Destinations | Planned API Endpoint |
|---|---|---|---|---|
| **Super User Dashboard** (`superuser-dashboard.html`) | `SuperUser` | Total Users, Vaults, Files, Open Threats, Pending Alerts, Recent Audit Trail, Top Risk Accounts | Create User (`user-list.html`), Create Vault (`vault-list.html`), System Settings (`settings.html`), Verify Hash Chain (`audit-verification.html`) | `GET /api/dashboards/overview` |
| **Security Admin Dashboard** (`security-admin-dashboard.html`) | `SecurityAdmin` | Active Threat Alerts, Locked Accounts count, High-Risk Users, Recent Threat Events & Rules summary | Review Threats (`threat-dashboard.html`), Unlock Accounts (`user-list.html`), Tune Rules (`threat-rules.html`) | `GET /api/dashboards/overview` |
| **Vault Manager Dashboard** (`vault-manager-dashboard.html`) | `VaultManager` | Managed Vaults count, Storage/File count, Active Share Links, Pending Guest Invites | New Vault (`vault-list.html`), Upload File (`file-explorer.html`), Manage Access (`vault-access.html`) | `GET /api/dashboards/overview` |
| **Member Dashboard** (`member-dashboard.html`) | `Member` | Accessible Vaults, Recent Files, My Share Links, Active Guest Invites | Browse Files (`file-explorer.html`), Create Share Link (`share-links.html`) | `GET /api/dashboards/overview` |
| **Guest Dashboard** (`guest-dashboard.html`) | `Guest` | Account Expiry countdown, Read-only Shared Vault/File list | Open File Explorer (`file-explorer.html`), View Notifications (`notifications.html`) | `GET /api/dashboards/overview` |
| **Auditor Dashboard** (`auditor-dashboard.html`) | `Auditor` | Audit Log Total, Hash Chain Status badge, Recent Critical Outcomes, Threat Summary (read-only) | Audit Logs (`audit-logs.html`), Verify Hash Chain (`audit-verification.html`) | `GET /api/dashboards/overview` |

#### C. User & Role Management (`3` pages — `Frontend/pages/users/`)

| Screen & File | Access | Components, Inputs & Validations | Buttons & Navigation | Planned API Endpoint |
|---|---|---|---|---|
| **User List** (`user-list.html`) | `SuperUser`, `SecurityAdmin` (unlock/lock scope) | Search, Role/Status filters, Users table (`FullName`, `Email`, `Role`, `Status`, `ThreatScore`), Create User modal | Create User (`SuperUser`), Lock/Unlock, Reset Threat Score (`PLANNED`), View Details -> `user-details.html` | `GET /api/users`, `POST /api/users`, `POST /api/users/{userId}/lock`, `POST /api/users/{userId}/unlock` |
| **User Details** (`user-details.html`) | `SuperUser`, `SecurityAdmin` | Profile edit form (`FullName`, `RoleId`, `ExpiryDate`, `Status`), recent user audit/threat summary | Save Changes, Lock/Unlock Account, Back -> `user-list.html` | `GET /api/users/{userId}`, `PUT /api/users/{userId}` |
| **Role Permissions Matrix** (`role-permissions.html`) | `SuperUser` (and read-only visibility where allowed) | Matrix table comparing all `6` roles against `Permissions` codes | Back to Users (`user-list.html`) | `GET /api/roles/matrix` |

#### D. Vault Management (`3` pages — `Frontend/pages/vaults/`)

| Screen & File | Access | Components, Inputs & Validations | Buttons & Navigation | Planned API Endpoint |
|---|---|---|---|---|
| **Vault List** (`vault-list.html`) | `SuperUser`, `VaultManager`, `Member`, `Guest` (filtered) | Classification filter (`Normal`, `Confidential`, `Top Secret`), Vault cards/table, Create Vault modal (`VaultName`, `Description`, `Classification`) | Create Vault (`SuperUser`/`VaultManager`), Open Details -> `vault-details.html`, Manage ACLs -> `vault-access.html` | `GET /api/vaults`, `POST /api/vaults` |
| **Vault Details** (`vault-details.html`) | Role/ACL permitted users | Metadata display/edit form (`VaultName`, `Description`, `Classification`, `IsActive`), quick file preview | Save Metadata, Browse Files -> `file-explorer.html`, Manage Access -> `vault-access.html` | `GET /api/vaults/{vaultId}`, `PUT /api/vaults/{vaultId}` |
| **Vault Access Control** (`vault-access.html`) | `SuperUser`, `VaultManager` | User selector, `CanView`, `CanDownload`, `CanUpload`, `CanShare` checkboxes, optional `ExpiresAt`, ACL table | Grant/Update Access, Revoke Access | `GET /api/vaults/{vaultId}/access`, `POST /api/vaults/{vaultId}/access`, `DELETE /api/vaults/{vaultId}/access/{userId}` |

#### E. File Explorer & Versioning (`3` pages — `Frontend/pages/files/`)

| Screen & File | Access | Components, Inputs & Validations | Buttons & Navigation | Planned API Endpoint |
|---|---|---|---|---|
| **File Explorer** (`file-explorer.html`) | `SuperUser`, `VaultManager`, `Member`, `Guest` (ACL-gated) | Vault selector, search bar, File table (`Name`, `Version`, `Size`, `SHA-256`, `Classification`), Upload File modal, Step-Up OTP modal for `Top Secret` vaults | Upload File, Download, Details -> `file-details.html`, Versions -> `file-versions.html`, Share -> `share-links.html`, Soft Delete | `GET /api/vaults/{vaultId}/files`, `POST /api/vaults/{vaultId}/files`, `GET /api/files/{fileId}/download`, `DELETE /api/files/{fileId}` |
| **File Details** (`file-details.html`) | Permitted users (`CanView`) | File metadata editor (`FileName`/notes where editable), SHA-256 checksum, MIME type, uploader, audit snippet | Save Metadata, Download, Version History -> `file-versions.html` | `GET /api/files/{fileId}`, `PUT /api/files/{fileId}` |
| **File Versions** (`file-versions.html`) | Permitted users (`CanView`/`CanUpload`) | Version timeline table (`VersionNumber`, `Size`, `FileHashSha256`, `Uploader`, `UploadedAt`), Upload New Version form | Upload New Version, Download Specific Version (`PLANNED`), Back -> `file-details.html` | `GET /api/files/{fileId}`, `POST /api/files/{fileId}/versions` |

#### F. Secure File Sharing & Guests (`3` pages — `Frontend/pages/sharing/`, `Frontend/pages/guests/`)

| Screen & File | Access | Components, Inputs & Validations | Buttons & Navigation | Planned API Endpoint |
|---|---|---|---|---|
| **Share Links** (`pages/sharing/share-links.html`) | `SuperUser`, `VaultManager`, `Member` (`CanShare`) | Active/Expired/Revoked share links table, Create Share Link modal (`FileId`, `ExpiresAt`, `MaxViews >= 1`, `AllowDownload`, `RequiresOtp`) | Create Share Link, Copy Token Link, Revoke Link, Preview -> `shared-access.html` | `GET /api/share-links`, `POST /api/share-links`, `DELETE /api/share-links/{linkId}` |
| **Shared File Access** (`pages/sharing/shared-access.html`) | Public / Token Holder | Share token input/query param, optional OTP input when `RequiresOtp = true`, file preview/download card | Verify & Access File, Download File (when `AllowDownload = true`) | `POST /api/share-links/access` |
| **Guest Invitations** (`pages/guests/guest-invitations.html`) | `SuperUser`, `VaultManager`, `Member` | Invitations table (`InvitedEmail`, `TargetVault`, `Status`, `ExpiresAt`), Invite Guest modal (`Email`, `TargetVaultId`, `ShareLinkId`, expiry days) | Send Invitation, Accept Demo/Token, Revoke Invitation | `GET /api/guest-invitations`, `POST /api/guest-invitations`, `POST /api/guest-invitations/accept`, `DELETE /api/guest-invitations/{invitationId}` |

#### G. Threat Detection & Security (`3` pages — `Frontend/pages/security/`)

| Screen & File | Access | Components, Inputs & Validations | Buttons & Navigation | Planned API Endpoint |
|---|---|---|---|---|
| **Threat Dashboard** (`threat-dashboard.html`) | `SuperUser`, `SecurityAdmin`, `Auditor` (read-only) | High-risk user leaderboard (`ThreatScore`, warning/critical bars), recent anomalies, Demo Attack Simulator button (`prototype`) | Inspect Events -> `threat-events.html`, Manage Rules -> `threat-rules.html`, Lock/Unlock (`SecurityAdmin`/`SuperUser`), Simulate Attack (demo) | `GET /api/threats/overview`, `POST /api/users/{userId}/lock`, `POST /api/users/{userId}/unlock` |
| **Threat Events** (`threat-events.html`) | `SuperUser`, `SecurityAdmin`, `Auditor` | Filterable telemetry log (`EventId`, `User`, `RuleCode`, `PointsAssigned`, `IpAddress`, `Details`, `CreatedAt`) | Filter by User/Rule, Jump to Threat Rules | `GET /api/threats/overview` (or paginated `GET /api/threats/events` `PLANNED`) |
| **Threat Rules** (`threat-rules.html`) | `SuperUser`, `SecurityAdmin`, `Auditor` (read-only) | Rules catalogue (`RuleCode`, `Severity`, `BaseScorePoints`, `IsActive`), inline/modal editor (points >= 0, enabled toggle) | Save Rule (`SecurityAdmin`/`SuperUser`) | `GET /api/threats/overview`, `PUT /api/threats/rules/{ruleId}` |

#### H. Audit Logs, Notifications & Settings (`4` pages — `Frontend/pages/audit/`, `Frontend/pages/settings/`)

| Screen & File | Access | Components, Inputs & Validations | Buttons & Navigation | Planned API Endpoint |
|---|---|---|---|---|
| **Audit Trail** (`pages/audit/audit-logs.html`) | `SuperUser`, `SecurityAdmin`, `Auditor` | Filter bar (User, Action, Outcome, Date), immutable table (`LogId`, `Timestamp`, `User`, `Action`, `Resource`, `Outcome`, `PrevHash`, `EntryHash`) | Filter/Search, Export (`PLANNED`), Go to Verification -> `audit-verification.html` | `GET /api/audit-logs` |
| **Audit Verification** (`pages/audit/audit-verification.html`) | `SuperUser`, `SecurityAdmin`, `Auditor` | Hash-chain status banner, verified entry count, tampered entry highlight, Prototype Tamper & Restore Demo buttons | Verify Full Hash Chain, Simulate Tamper (demo), Restore Tamper (demo) | `POST /api/audit-logs/verify` |
| **Notifications** (`pages/settings/notifications.html`) | All authenticated roles (scoped) | Alert & email outbox list (`Subject`, `Severity`/`Type`, `Status`, `CreatedAt`, `SentAt`) | Refresh / Filter (global alerts for Admin/SuperUser; own notifications for standard users) | `GET /api/notifications` |
| **Settings & Profile** (`pages/settings/settings.html`) | All roles (Profile & Sessions); `SuperUser` only (System Settings tab) | Left settings sub-nav (`Profile`, `Sessions`, `Security / System Config`), FullName editor, Active Sessions list (`Revoke`), key/value System Settings editor | Save Profile, Revoke Session, Save System Setting (`SuperUser`) | `PUT /api/users/me`, `GET /api/sessions`, `DELETE /api/sessions/{sessionId}`, `GET /api/settings`, `PUT /api/settings/{key}` |

#### I. Reusable Modals & Shared UI Components (`Frontend/js/ui.js`)
Modal dialogs exist dynamically across pages (Create User, Create Vault, Grant Vault Access, Upload File, Upload New Version, Step-Up Top-Secret OTP Dialog, Create Share Link, Invite Guest, Confirmation Dialogs, and Non-Blocking Toast Alerts).

---

## 5. Six User Roles and Permissions

### 5.1 Role Definitions & Navigation Visibility (`Frontend/js/auth.js`)

| RoleId | Role Enum (`CoreEnums`) | Frontend Allowed Navigation Menus (`getAllowedMenusForRole`) | Primary Scope |
|---|---|---|---|
| `1` | `SuperUser` | Dashboard, Users & Roles, Role Matrix, Vault Oversight, File Explorer, Share Links, Guest Invitations, Threat Monitor, Threat Events, Threat Rules, Audit Trail, Verify Hash Chain, Notifications, Settings (all `14` items) | Full system governance & break-glass oversight (`isSystemAccount` / full perms) |
| `2` | `SecurityAdmin` | Dashboard, Threat Telemetry, Threat Events, Threat Rules, Account Lockouts (`user-list.html`), Audit Review, Verify Hash Chain, Notifications, Settings | Threat rules, lockout response, security & audit review |
| `3` | `VaultManager` | Dashboard, Vaults, File Explorer, Share Links, Guest Invitations, Notifications, Settings | Creates vaults, assigns `VaultAccess`, uploads/shares documents, invites guests |
| `4` | `Member` | Dashboard, My Vaults, File Explorer, My Shared Links, Guest Invitations, Notifications, Settings | Collaborates inside ACL-assigned vaults per `CanView`/`CanDownload`/`CanUpload`/`CanShare` |
| `5` | `Guest` | Dashboard, Shared Files (`file-explorer.html`), Notifications, Settings | Strictly read-only, time-bounded external access (account expiry enforced) |
| `6` | `Auditor` | Dashboard, Audit Trail, Verify Hash Chain, Threat Overview, Threat Events, Threat Rules, Notifications, Settings | Read-only compliance, cryptographic ledger & threat inspection; **cannot mutate data** |

### 5.2 Consolidated Role-Permission Matrix

Legend: `YES` = Permitted | `ACL` = Only if `VaultAccess` flag (`CanView`/`CanDownload`/`CanUpload`/`CanShare`) is granted and unexpired | `RO` = Read-only | `NO` = Denied

| Capability / Operation | SuperUser (1) | SecurityAdmin (2) | VaultManager (3) | Member (4) | Guest (5) | Auditor (6) |
|---|---|---|---|---|---|---|
| Manage Users & Roles (`USER_MANAGE`) | YES | NO | NO | NO | NO | NO |
| Lock / Unlock Accounts (`USER_LOCK`) | YES | YES | NO | NO | NO | NO |
| View Security / Audit Logs (`AUDIT_VIEW`, `AUDIT_VERIFY`) | YES | YES (Review/Verify) | NO | NO | NO | YES (`RO`) |
| View & Edit Threat Rules (`THREAT_VIEW`, `THREAT_MANAGE`) | YES | YES | NO | NO | NO | View Only (`RO`) |
| Create / Edit Vaults (`VAULT_CREATE`) | YES | NO | YES | NO | NO | NO |
| Assign `VaultAccess` (`VAULT_ACCESS_MANAGE`) | YES | NO | YES (owned/managed) | NO | NO | NO |
| View / Download Files | YES | NO (unless ACL) | ACL / Owner | ACL | ACL (read-only) | NO |
| Upload New Files / Versions | YES | NO | ACL / Owner | ACL (`CanUpload`) | NO | NO |
| Create Share Links (`SHARE_CREATE`) | YES | NO | ACL (`CanShare`) | ACL (`CanShare`) | NO | NO |
| Invite Guests (`GUEST_INVITE`) | YES | NO | YES | Limited (`api.js`) | NO | NO |
| Edit `SystemSettings` | YES | NO | NO | NO | NO | NO |

> [!CAUTION]
> **Security Rule — UI Hiding Is Not Authorization:**  
> Filtering menus in `Frontend/js/auth.js` only improves UX. Every `Fortress.Api` endpoint **must** independently enforce authentication, session validity, `Status == Active` (non-locked, non-expired), RBAC `RolePermissions`, per-vault `VaultAccess` flags, and `Top Secret` step-up verification in backend middleware / `AccessGuard`.

---

## 6. Backend Architecture and Modules (17 Modules)

All 17 modules below follow a 3-layer separation inside `Backend/`: **Controllers (`Fortress.Api` — `PLANNED`) -> Services (`Fortress.Services`) -> Repositories (`Fortress.Data`) -> Entities/Interfaces (`Fortress.Core`)**. Reference symbols listed below come from `c:\Users\DELL\Desktop\fotress sem project`; items marked `PLANNED` do not exist yet and must be authored when building `Fortress.Api`.

1. **User and Role Management**
   - *Reference:* `User.cs`, `ConcreteUsers.cs`, `UserFactory.cs`, `UserRepository.cs`, `CoreEnums.cs`
   - *Planned:* `UsersController` (`GET/POST /api/users`, `GET/PUT /api/users/{id}`, `GET /api/roles/matrix`, `PUT /api/users/me`), `UserService`
   - *Responsibilities:* Create users, map roles via `UserFactory`, update profile/role/expiry, enforce `isSystemAccount` protections.
2. **Authentication and Registration**
   - *Reference:* `AuthenticationService.cs`, `SessionManager.cs`, `CryptoHelper.cs`, `UserRepository.cs`
   - *Planned:* `AuthController` (`POST /api/auth/login`, `/register`, `/logout`)
   - *Responsibilities:* Salted PBKDF2 password verification (`PasswordHash`, `Salt`), recording `LoginAttempts`, issuing/revoking `UserSessions`, validating account expiry and lockout state.
3. **OTP Verification**
   - *Reference:* `OtpService.cs`, `OtpRepository.cs`, `SmtpEmailSender.cs`
   - *Planned:* `POST /api/auth/otp/send`, `POST /api/auth/verify-otp`
   - *Responsibilities:* Generate 6-digit codes, hash with salt (`OtpCodes`), track expiry, attempt limits, resend throttling, consumption flags for `REGISTER`, `LOGIN`, `RESET`, and `TOP_SECRET`.
4. **Password Reset**
   - *Reference:* `AuthenticationService.cs`, `OtpService.cs`, `CryptoHelper.cs`
   - *Planned:* `POST /api/auth/password-reset/request`, `POST /api/auth/password-reset/confirm`
   - *Responsibilities:* Issue `RESET` OTP without revealing account existence publicly, verify code, rotate password hash/salt, revoke existing sessions.
5. **Access Control (`AccessGuard`)**
   - *Reference:* `AccessGuard.cs`, `AccessDeniedException` / `FortressExceptions.cs`
   - *Planned:* `AccessGuardFilter` / middleware in `Fortress.Api`
   - *Responsibilities:* 9-stage centralized verification (authenticated session, active user status, not expired, role permission check, `VaultAccess` check for `View`/`Download`/`Upload`/`Share`, and `Top Secret` step-up verification).
6. **Vault Management**
   - *Reference:* `VaultService.cs`, `VaultRepository.cs`, `DomainEntities.cs` (`Vault`, `VaultAccess`)
   - *Planned:* `VaultsController` (`GET/POST /api/vaults`, `GET/PUT /api/vaults/{id}`, `GET/POST/DELETE /api/vaults/{id}/access`)
   - *Responsibilities:* Vault CRUD, classification validation, owner checks, granular per-user ACL grants/revocations with optional expiration.
7. **File Management**
   - *Reference:* `FileService.cs`, `FileRepository.cs`, `CryptoHelper.cs`
   - *Planned:* `FilesController` (`GET/POST /api/vaults/{id}/files`, `GET/PUT/DELETE /api/files/{id}`, `GET /api/files/{id}/download`)
   - *Responsibilities:* Stream upload, filename sanitization, SHA-256 checksum computation, storage persistence, metadata update (`PLANNED`), soft delete (`IsDeleted`, `DeletedAt`, `DeletedBy`).
8. **File Versioning**
   - *Reference:* `FileService.cs`, `FileRepository.cs` (`FileVersion` entity)
   - *Planned:* `POST /api/files/{id}/versions`, `GET /api/files/{id}/versions/{versionNumber}/download`
   - *Responsibilities:* Increment `CurrentVersionNumber`, store immutable `FileVersions` rows (`VersionNumber` unique per `FileId`), keep previous blobs intact.
9. **Secure File Sharing**
   - *Reference:* `ShareService.cs`, `ShareRepository.cs` (`ShareLink` entity)
   - *Planned:* `ShareLinksController` (`GET/POST /api/share-links`, `DELETE /api/share-links/{id}`, `POST /api/share-links/access`)
   - *Responsibilities:* Generate high-entropy tokens, store `TokenHash`, enforce `ExpiresAt`, `MaxViews` vs `ViewsUsed`, `AllowDownload`, `RequiresOtp`, and revocation.
10. **Guest Invitations and Management**
    - *Reference:* `GuestInvitation` domain/table in SQL & ERD (`ShareRepository` / planned `GuestRepository` + `GuestService`)
    - *Planned:* `GuestsController` (`GET/POST /api/guest-invitations`, `POST /api/guest-invitations/accept`, `DELETE /api/guest-invitations/{id}`)
    - *Responsibilities:* Invite external email scoped to a `TargetVaultId` or `ShareLinkId`, track `Pending`/`Accepted`/`Revoked`/`Expired` lifecycle, bind `AccountExpiryDate`.
11. **Threat Detection**
    - *Reference:* `ThreatEngine.cs`, `ThreatRepository.cs`
    - *Planned:* `ThreatsController` (`GET /api/threats/overview`, `PUT /api/threats/rules/{id}`)
    - *Responsibilities:* Evaluate security events (`FAILED_LOGIN`, `UNAUTHORIZED_ACCESS`, `RATE_SPIKE`, etc.) against active `ThreatRules`, persist `ThreatEvents`.
12. **Threat Scoring and Account Locking**
    - *Reference:* `ThreatEngine.cs`, `ThreatDecayService.cs`, `UserRepository.cs`
    - *Planned:* `POST /api/users/{id}/lock`, `POST /api/users/{id}/unlock`, background hosted timer (`IHostedService`) wrapping `ThreatDecayService`
    - *Responsibilities:* Accumulate `Users.ThreatScore`, trigger warning/critical alerts, auto-lock user and revoke active `UserSessions` when critical threshold is crossed, decay score periodically over clean intervals.
13. **Audit Logging**
    - *Reference:* `AuditLogger.cs`, `AuditRepository.cs`
    - *Planned:* `AuditController` (`GET /api/audit-logs`)
    - *Responsibilities:* Append-only recording of every auth, access-control decision (`Allowed`/`Denied`), mutation, threat event, and admin override (`IsOverride` / `Details`) with caller IP/device metadata.
14. **Audit Hash-Chain Verification**
    - *Reference:* `AuditLogger.cs`, `CryptoHelper.cs`, `AuditRepository.cs`
    - *Planned:* `POST /api/audit-logs/verify`
    - *Responsibilities:* Recompute canonical SHA-256 hash per row from `LogId = 1..N` linking `PreviousHash` -> `CurrentHash` / `EntryHash`; immediately report first broken `LogId` if modified or deleted.
15. **Notifications**
    - *Reference:* `SmtpEmailSender.cs` + SQL `EmailNotifications`
    - *Planned:* `NotificationsController` (`GET /api/notifications`), transactional outbox worker
    - *Responsibilities:* Queue OTP emails and critical security alerts, track `Pending`/`Sent`/`Failed` + `ErrorMessage`, expose in-app notification feed scoped by role.
16. **Dashboard and Analytics Services**
    - *Reference:* `DashboardViewModel.cs`
    - *Planned:* `DashboardsController` (`GET /api/dashboards/overview`), `DashboardService`
    - *Responsibilities:* Aggregate role-tailored metrics (counts, risk top-list, recent audit/threat/vault activity) so each of the 6 role dashboards receives only authorized telemetry.
17. **System Configuration**
    - *Reference:* SQL `SystemSettings` (`02_CreateTables.sql`, `08_SeedData.sql`)
    - *Planned:* `SettingsController` (`GET /api/settings`, `PUT /api/settings/{key}`) + `GET /api/sessions`, `DELETE /api/sessions/{id}`
    - *Responsibilities:* Read/update runtime thresholds (`THREAT_WARNING_LIMIT`, `THREAT_CRITICAL_LIMIT`, OTP expiry, max failed attempts) strictly gated to `SuperUser`.

---

## 7. Database Design Specification (18 Tables)

> [!NOTE]
> **Reconciled Schema Baseline (`LOCKED`)**  
> Two reference schema sources existed in `c:\Users\DELL\Desktop\fotress sem project`: **`Database/Scripts/02_CreateTables.sql`** (deployed on `.\SQLEXPRESS` `FortressDB`) and **`build_full_erd_with_crowfoot.js`**. Verification confirmed all 7 reference `Fortress.Data` repositories, `10` SPs, `3` triggers, and `4` views bind directly to `02_CreateTables.sql`. The team standardizes on **`02_CreateTables.sql` + additive ERD security columns** (Section 7.2 & Section 9.4).

### 7.1 All 18 Normalized Tables & Relationships

| # | Canonical Concept | `build_full_erd_with_crowfoot.js` Name & Key Columns | Key Relationships (Crow's Foot Cardinality) |
|---|---|---|---|
| 1 | Roles | `Roles` (`RoleId TINYINT PK`, `RoleName VARCHAR(50)`, `Description`) | `1 : 0..*` -> `Users`; `1 : 1..*` -> `RolePermissions` |
| 2 | Permissions | `Permissions` (`PermissionId SMALLINT PK`, `PermissionCode VARCHAR(50)`, `Category VARCHAR(30)`) | `1 : 1..*` -> `RolePermissions` |
| 3 | Role-Permissions | `RolePermissions` (`RoleId PK/FK`, `PermissionId PK/FK`) | M:N bridge between `Roles` and `Permissions` |
| 4 | Users | `Users` (`UserId INT PK`, `Email`, `PasswordHash`, `PasswordSalt`, `RoleId FK`, `FailedLoginAttempts`, `LockoutExpiresAt`, `IsLocked`, `LockoutReason`, `LockedAt`, `IsActive`, `AccountExpiryDate`) | Owned by `Roles`; owns `Vaults`; establishes `UserSessions`, `OtpCodes`, `GuestInvitations`, `ThreatEvents` |
| 5 | OTP Codes | `OtpCodes` (`OtpId BIGINT PK`, `UserId FK`, `OtpHash VARCHAR(64)`, `Salt VARCHAR(32)`, `AttemptsUsed`, `MaxAttempts`, `IsConsumed`) | `1 : 0..*` from `Users` |
| 6 | Login Attempts | `LoginAttempts` (`AttemptId BIGINT PK`, `EmailAttempted`, `UserId FK NULL`, `UserAgent`, `IsSuccess`, `FailureReason`, `AttemptedAt`) | `0..1 : 0..*` from `Users` |
| 7 | User Sessions | `UserSessions` (`SessionId BIGINT PK`, `UserId FK`, `SessionTokenHash UK`, `IpAddress`, `UserAgent`, `TopSecretVaultId FK NULL`, `TopSecretTokenExpiresAt`, `CreatedAt`, `LastActivityAt`, `ExpiresAt`, `IsRevoked`) | `1 : 0..*` from `Users`; `0..1 : 0..*` optional step-up link to `Vaults` |
| 8 | Vaults | `Vaults` (`VaultId INT PK`, `VaultName`, `Description`, `Classification CHK`, `OwnerId FK`, `IsActive`, `CreatedAt`, `UpdatedAt`) | Owned by `Users`; governs `VaultAccess`; contains `Files` |
| 9 | Vault Access ACL | `VaultAccess` (`VaultId PK/FK`, `UserId PK/FK`, `CanView`, `CanDownload`, `CanUpload`, `CanShare`, `GrantedBy FK`, `GrantedAt`, `ExpiresAt NULL`) | M:N bridge between `Vaults` and `Users` |
| 10 | Files | `Files` (`FileId BIGINT PK`, `VaultId FK`, `OriginalFileName`, `CurrentVersionNumber CHK`, `UploaderId FK`, `IsDeleted`, `DeletedAt`, `DeletedBy FK`, `CreatedAt`, `UpdatedAt`) | `1 : 0..*` from `Vaults`; `1 : 1..*` -> `FileVersions`; `1 : 0..*` -> `ShareLinks` |
| 11 | File Versions | `FileVersions` (`VersionId BIGINT PK`, `FileId FK`, `VersionNumber UK(with FileId)`, `StoragePath`, `FileSizeBytes CHK`, `FileHashSha256 VARCHAR(64)`, `MimeType`, `UploaderId FK`, `UploadedAt`) | `1 : 1..*` child of `Files` |
| 12 | Share Links | `ShareLinks` (`LinkId BIGINT PK`, `FileId FK`, `CreatedBy FK`, `TokenHash UK`, `ExpiresAt`, `MaxViews CHK`, `ViewsUsed CHK`, `AllowDownload`, `RequiresOtp`, `IsRevoked`, `RevokedAt`, `RevokedBy FK`, `CreatedAt`) | `1 : 0..*` from `Files`; `0..1 : 0..*` -> `GuestInvitations` |
| 13 | Guest Invitations | `GuestInvitations` (`InvitationId INT PK`, `InviterId FK`, `InvitedEmail`, `ShareLinkId FK NULL`, `TargetVaultId FK NULL`, `Status CHK`, `ExpiresAt`, `AcceptedAt`, `AcceptedUserId FK`, `CreatedAt`) | `1 : 0..*` from `Users`; `0..1 : 0..*` from `ShareLinks` |
| 14 | Threat Rules | `ThreatRules` (`RuleId SMALLINT PK`, `RuleCode UK`, `RuleName`, `Severity CHK`, `BaseScorePoints CHK`, `Description`, `IsActive`, `UpdatedAt`) | `1 : 0..*` -> `ThreatEvents` |
| 15 | Threat Events | `ThreatEvents` (`EventId BIGINT PK`, `UserId FK`, `RuleId FK`, `EventDetails`, `IpAddress`, `PointsAssigned`, `CreatedAt`) | `1 : 0..*` from `Users` and `ThreatRules` |
| 16 | Audit Log Ledger | `AuditLog` (`LogId BIGINT PK`, `Timestamp`, `UserId FK NULL`, `Action`, `Resource`, `Outcome CHK`, `IpAddress`, `Details`, `PreviousHash VARCHAR(64)`, `CurrentHash VARCHAR(64)`) | `0..1 : 0..*` from `Users` |
| 17 | System Config | `SystemConfiguration` (`ConfigKey VARCHAR(50) PK`, `ConfigValue NVARCHAR(255)`, `DataType`, `Description`, `UpdatedAt`) | Standalone configuration table |
| 18 | Outbox Notifications | `AlertNotifications` (`AlertId BIGINT PK`, `RecipientEmail`, `AlertSeverity CHK`, `Subject`, `MessageBody NVARCHAR(MAX)`, `Status CHK`, `CreatedAt`, `SentAt NULL`, `ErrorMessage NULL`) | Standalone transactional outbox |

### 7.2 Reconciled ERD vs SQL Script Decisions (`LOCKED`)

| Area | Baseline (`02_CreateTables.sql`) | ERD (`build_full_erd_with_crowfoot.js`) | Locked Canonical Standard |
|---|---|---|---|
| **Table #17 & #18 Names** | `SystemSettings` (`SettingKey`/`SettingValue`), `EmailNotifications` | `SystemConfiguration`, `AlertNotifications` | Keep **`SystemSettings`** and **`EmailNotifications`** (matches SQL SPs, `08_SeedData.sql`, and `Frontend/js/mock-data.js`). |
| **Primary Key & Hash Types** | `INT`/`BIGINT` (`AuditLog`), `UNIQUEIDENTIFIER` (`UserSessions.SessionId`), `VARBINARY` hashes | `TINYINT`/`SMALLINT`/`BIGINT`, `VARCHAR` hex hashes | Keep **`02_CreateTables.sql` PK & `VARBINARY` hash types** (existing SPs and 7 `Fortress.Data` repositories map 1:1). |
| **`Users` Lockout & Cooldown** | `Status NVARCHAR(25)`, `ExpiryDate`, `ThreatScore`; lacked cooldown counter | `FailedLoginAttempts TINYINT`, `LockoutExpiresAt`, `LockoutReason`, `LockedAt` | Keep `Users.Status` + `ExpiryDate`, and **add `FailedLoginAttempts` (`DEFAULT 0`), `LockoutExpiresAt`, `LockoutReason`, `LockedAt`**. Also fix `UserRepository.Update` to support password reset hash/salt rotation. |
| **`UserSessions` Step-Up Auth** | `SessionId UNIQUEIDENTIFIER`, `SessionTokenHash` | Added `TopSecretVaultId FK`, `TopSecretTokenExpiresAt` (`10m` TTL) | Keep `SessionId UNIQUEIDENTIFIER` and **add `TopSecretVaultId INT NULL` (`FK -> Vaults`) + `TopSecretTokenExpiresAt DATETIME2 NULL`**. |
| **`VaultAccess`, `ShareLinks`, `GuestInvitations`** | Base ACL, share, and `LinkId`-based guest tables | `VaultAccess.ExpiresAt`, `ShareLinks.AllowDownload`/`RequiresOtp`, `GuestInvitations.TargetVaultId` | **Add nullable/defaulted `VaultAccess.ExpiresAt`, `ShareLinks.AllowDownload` (`DEFAULT 1`), `ShareLinks.RequiresOtp` (`DEFAULT 1`)** cleanly without breaking existing SPs. |
| **`Vaults.Classification`** | Live `FortressDB` had `('Top Secret', 'Confidential', 'Normal')` with `0` `'Top Secret'` rows and `10` `'Confidential'` rows | `CHK` constraint | **Update `CK_Vaults_Classification` to `('Normal', 'Confidential', 'TopSecret')`** (`TopSecret` canonical everywhere; `"Top Secret"` UI label only). |

Reference SQL suite also includes **10 stored procedures** (`04_CreateProcedures.sql`), **3 triggers** (`05_CreateTriggers.sql`), **4 views** (`06_CreateViews.sql`), **8 non-clustered indexes** (`07_CreateIndexes.sql`), and seed data (`08_SeedData.sql`). Four missing reference repositories (`UserSessionRepository`, `GuestRepository`, `NotificationRepository`, `SystemSettingRepository`) are `PLANNED` in `Backend/Fortress.Data/`.

---

## 8. File Storage & Security

1. **Storage Isolation:** Vault blobs live outside `Frontend/` and `Backend/` source trees inside `Storage/` (`gitignored`). Never serve `Storage/` as static web files (`UseStaticFiles` must exclude `Storage/`).
2. **Safe File Naming & Path Traversal Prevention:** Never construct disk paths directly from `OriginalFileName`. Generate UUID/versioned storage keys (e.g., `Storage/vault-{VaultId}/file-{FileId}/v{VersionNumber}.dat` or `.enc`), resolve with `Path.GetFullPath()`, and verify the canonical path starts with the configured root prefix.
3. **Integrity & Immutable Versioning:** Compute `SHA-256` on upload and store `FileHashSha256`, `FileSizeBytes`, and validated `MimeType` in `FileVersions`. Uploading a new version inserts version `N+1` and updates `Files.CurrentVersionNumber`; older versions are never overwritten.
4. **Soft Deletion:** Deleting a file sets `Files.IsDeleted = 1`, `DeletedAt`, and `DeletedBy`, retaining audit traceability and preventing broken `AuditLog`/`ShareLinks` foreign keys.
5. **Upload Validation (`PLANNED` in `FilesController`):** Validate max file size from `SystemSettings`, reject executable/disallowed MIME/extension pairs, and check `VaultAccess.CanUpload` before writing bytes to disk.
6. **Encryption at Rest (`PLANNED`):** Apply AES encryption helpers (`CryptoHelper`) to blobs written under `Storage/` and store key material in user secrets/environment variables—never hardcoded in `appsettings.json`.

---

## 9. Security, Threat Detection & Locked Decisions

### 9.1 Authentication & Credential Security
- Passwords hashed with salted PBKDF2 (`CryptoHelper`); never store or log plaintext passwords or raw OTP codes.
- OTP codes expire quickly, enforce max attempts (`AttemptsUsed`/`MaxAttempts`), and throttle resends (`ResendCount`/`LastSentAt`).
- Share link tokens and session tokens are stored hashed (`TokenHash`, `SessionTokenHash`) in SQL Server.

### 9.2 Threat Detection, Scoring & Decay
- Security-relevant events (failed logins, OTP brute force, denied vault access, rapid downloads, share tampering) create `ThreatEvents` tied to `ThreatRules`.
- `Users.ThreatScore` (`0–100` clamped in `api.js`) increases by the rule's points. Crossing warning triggers a high-priority notification; crossing critical auto-locks the user (`Status = 'Locked'` / `IsLocked = 1`), revokes all active `UserSessions`, writes `ACCOUNT_AUTO_LOCKED` to `AuditLog`, and dispatches a critical security alert.
- `ThreatDecayService` reduces `ThreatScore` over clean time windows.

### 9.3 Tamper-Evident Audit Hash Chain
- Every `AuditLog` entry computes `SHA-256(LogId | Timestamp | UserId | Action | Resource | Outcome | IpAddress | Details | PreviousHash)` (exact canonical field concatenation must match between `CryptoHelper` / `AuditLogger` in C# and `computeCanonicalAuditHash` in `Frontend/js/mock-data.js` while prototype mode remains active).
- `LogId = 1` chains from `"0".repeat(64)`. Verification iterates rows sequentially and flags the exact `LogId` where stored hash diverges or `PreviousHash` breaks.

### 9.4 Locked Architectural & Schema Decisions (`LOCKED`)

> [!IMPORTANT]
> The following **5 core architecture & schema decisions** have been verified against SQL, C#, and `Frontend/` and are formally locked across all layers:

1. **Schema Baseline (`02_CreateTables.sql` + Additive ERD Columns):** Use `02_CreateTables.sql` (`SystemSettings`, `EmailNotifications`, `Users.Status`, `UNIQUEIDENTIFIER` sessions, `VARBINARY` hashes, existing SPs/triggers/views) as the database baseline, adding nullable/defaulted ERD security columns (`Users.FailedLoginAttempts`, `LockoutExpiresAt`, `LockoutReason`, `LockedAt`; `UserSessions.TopSecretVaultId`, `TopSecretTokenExpiresAt`; `VaultAccess.ExpiresAt`; `ShareLinks.AllowDownload`, `RequiresOtp`) via additive migration. Fix `UserRepository.Update()` so password resets persist new `PasswordHash`/`Salt`, and implement the `4` missing `Fortress.Data` repositories (`UserSession`, `GuestInvitation`, `EmailNotification`, `SystemSetting`).
2. **Threat Thresholds & Brute-Force Cooldown Separation:** Keep **`40` (`THREAT_SUSPICIOUS_LIMIT`)** and **`70` (`THREAT_CRITICAL_LIMIT`)** enforced across `SystemSettings`, `ThreatEngine`, `sp_RecalculateThreat`, `TR_EnforceThreatLockout`, `vw_ThreatDashboard`, and `Frontend/js/api.js`. Keep consecutive bad-password cooldown **`Users.FailedLoginAttempts`** (`MAX_FAILED_LOGIN_ATTEMPTS = 5`, `FAILED_LOGIN_COOLDOWN_MINUTES = 15`, setting `LockoutExpiresAt` and resetting on valid login) cleanly separate from cumulative `ThreatScore` (`0–100`).
3. **Canonical Classification (`TopSecret` Internal/DB + `"Top Secret"` UI Label):** Standardize on **`TopSecret`** as the single canonical value in SQL (`CK_Vaults_Classification CHECK (Classification IN ('Normal', 'Confidential', 'TopSecret'))`), C# (`VaultClassification.TopSecret`), JSON APIs, and `Frontend/js/mock-data.js`. Display **`"Top Secret"`** strictly in UI presentation (`Frontend/js/ui.js`). Live `FortressDB` contains `0` `'Top Secret'` rows (`10` `'Confidential'` rows), so updating `CK_Vaults_Classification` requires zero row data changes and resolves the pre-existing `VaultRepository.CreateVault`/`UpdateVault` mismatch.
4. **Top Secret Step-Up Auth (10-Minute Session + Vault-Scoped):** Persist `TopSecretVaultId INT NULL` (`FK -> dbo.Vaults`) and `TopSecretTokenExpiresAt DATETIME2 NULL` on `dbo.UserSessions`. Verifying `OtpPurpose.SENSITIVE_ACTION` grants `10`-minute access scoped strictly to that `(SessionId, VaultId)` pair; `AccessGuard.Check()` validates active grant validity on every request, and logout/lockout (`IsRevoked = 1`) revokes it immediately.
5. **Full Backend API Parity (`Fortress.Api`):** Implement all `PLANNED` endpoints in **Section 10** (`Auth`, `Dashboards`, `Users` CRUD + Lock/Unlock + `/me`, `Roles` matrix, `Vaults` + `VaultAccess`, `Files` + `FileVersions` + metadata rename + soft delete + version download, `ShareLinks`, `GuestInvitations`, `Threats` + rule editing, `Audit` filtered logs + verify, `Notifications`, `Sessions`, and `SystemSettings`) so every existing screen and button across all `30` `Frontend/` pages connects end-to-end without removing functionality.

---

## 10. REST API Reference (`PLANNED`)

All endpoints below are `PLANNED` inside `Fortress.Api` and match the contracts expected by `Frontend/js/api.js`. Unless marked `Public`, requests require an authenticated session (`Authorization: Bearer <token>` or HttpOnly cookie + CSRF header).

**Standard Error Envelope (`apiError` in `api.js`):**
```json
{
  "status": 403,
  "errorCode": "ACCESS_DENIED",
  "message": "Human-readable reason.",
  "details": {}
}
```
Common HTTP codes: `200 OK`, `201 Created`, `400 VALIDATION_ERROR`, `401 UNAUTHORIZED`, `403 ACCESS_DENIED`, `404 NOT_FOUND`, `409 CONFLICT`, `423 ACCOUNT_LOCKED`, `429 RATE_LIMITED`.

| Domain | Method & Route | Allowed Roles | `api.js` Method | Notes / Request & Response |
|---|---|---|---|---|
| **Auth** | `POST /api/auth/login` | Public | `login()` | `{ email, password }` -> pending OTP session or auth token |
| **Auth** | `POST /api/auth/register` | Public | `register()` | `{ fullName, email, password, inviteToken? }` -> triggers `REGISTER` OTP |
| **Auth** | `POST /api/auth/otp/send` | Public / Pending | `sendOtp()` | `{ email, purpose }` -> sends 6-digit OTP |
| **Auth** | `POST /api/auth/verify-otp` | Public / Pending | `verifyLoginOtp()`, `verifyRegisterOtp()` | `{ email, code, purpose }` -> session token + user profile or activation |
| **Auth** | `POST /api/auth/password-reset/request` | Public | `requestPasswordReset()` | `{ email }` -> queues `RESET` OTP |
| **Auth** | `POST /api/auth/password-reset/confirm` | Public | `confirmPasswordReset()` | `{ email, code, newPassword }` -> updates password hash, revokes sessions |
| **Auth** | `POST /api/auth/logout` | Authenticated | `logout()` | Revokes active `UserSessions` row |
| **Dashboard** | `GET /api/dashboards/overview` | All 6 roles | `getDashboard()` | Returns role-scoped KPI summary, recent activity, alerts |
| **Users** | `GET /api/users` | `SuperUser`, `SecurityAdmin` | `getUsers()` | Filterable list of users (`UserId`, `FullName`, `Email`, `RoleId`, `Status`, `ThreatScore`) |
| **Users** | `GET /api/users/{userId}` | `SuperUser`, `SecurityAdmin` | `getUserById()` | Full user details + recent activity |
| **Users** | `POST /api/users` | `SuperUser` | `createUser()` | `{ fullName, email, password, roleId, expiryDate? }` (`201 Created`) |
| **Users** | `PUT /api/users/{userId}` | `SuperUser`, `SecurityAdmin` (limited) | `updateUser()` | Update role/name/expiry/status |
| **Users** | `PUT /api/users/me` | Authenticated | `updateMyProfile()` | `{ fullName }` -> self profile update |
| **Users** | `POST /api/users/{userId}/lock` | `SuperUser`, `SecurityAdmin` | `lockUser()` | `{ reason? }` -> locks user & revokes sessions |
| **Users** | `POST /api/users/{userId}/unlock` | `SuperUser`, `SecurityAdmin` | `unlockUser()` | `{ resetThreatScore? }` -> unlocks user |
| **Roles** | `GET /api/roles/matrix` | `SuperUser` | `getRoleMatrix()` | All 6 roles & mapped permission codes |
| **Vaults** | `GET /api/vaults` | `SuperUser`, `VaultManager`, `Member`, `Guest` | `getVaults()` | Returns owned + `VaultAccess`-permitted vaults |
| **Vaults** | `GET /api/vaults/{vaultId}` | Permitted | `getVaultById()` | Vault details + caller ACL flags |
| **Vaults** | `POST /api/vaults` | `SuperUser`, `VaultManager` | `createVault()` | `{ vaultName, description, classification }` |
| **Vaults** | `PUT /api/vaults/{vaultId}` | `SuperUser`, `VaultManager` | `updateVault()` | `{ vaultName, description, classification, isActive }` |
| **Vault ACL** | `GET /api/vaults/{vaultId}/access` | `SuperUser`, `VaultManager` | `getVaultAccess()` | List of `VaultAccess` entries for vault |
| **Vault ACL** | `POST /api/vaults/{vaultId}/access` | `SuperUser`, `VaultManager` | `grantVaultAccess()` | `{ userId, canView, canDownload, canUpload, canShare, expiresAt? }` |
| **Vault ACL** | `DELETE /api/vaults/{vaultId}/access/{userId}` | `SuperUser`, `VaultManager` | `revokeVaultAccess()` | Removes user access to vault |
| **Files** | `GET /api/vaults/{vaultId}/files` | ACL (`CanView`) | `getVaultFiles()` | Non-deleted files in vault (step-up gated if `Top Secret`) |
| **Files** | `GET /api/files/{fileId}` | ACL (`CanView`) | `getFileById()` | File metadata + `FileVersions` list |
| **Files** | `POST /api/vaults/{vaultId}/files` | ACL (`CanUpload`) | `uploadFile()` | Multipart `FormData` file upload -> computes SHA-256 & v1 |
| **Files** | `PUT /api/files/{fileId}` | ACL (`CanUpload`) / Manager | `updateFileMetadata()` | Update editable metadata (name/notes) |
| **Files** | `POST /api/files/{fileId}/versions` | ACL (`CanUpload`) | `uploadFileVersion()` | Multipart `FormData` new version -> `v(N+1)` |
| **Files** | `GET /api/files/{fileId}/download` | ACL (`CanDownload`) | `downloadFile()` | Binary stream + `Content-Disposition` (optional `?version=`) |
| **Files** | `DELETE /api/files/{fileId}` | `SuperUser`, `VaultManager` | `deleteFile()` | Soft deletes file (`IsDeleted = 1`) |
| **Sharing** | `GET /api/share-links` | `SuperUser`, `VaultManager`, `Member` | `getShareLinks()` | Share links owned/managed by caller (all for SuperUser) |
| **Sharing** | `POST /api/share-links` | ACL (`CanShare`) | `createShareLink()` | `{ fileId, expiresAt, maxViews, allowDownload, requiresOtp }` |
| **Sharing** | `DELETE /api/share-links/{linkId}` | Creator / Manager / `SuperUser` | `revokeShareLink()` | Sets `IsRevoked = 1` |
| **Sharing** | `POST /api/share-links/access` | Public / Token | `accessSharedFile()` | `{ token, otpCode? }` -> validates limits, increments `ViewsUsed` |
| **Guests** | `GET /api/guest-invitations` | `SuperUser`, `VaultManager`, `Member` | `getGuestInvitations()` | List of sent/managed invitations |
| **Guests** | `POST /api/guest-invitations` | `SuperUser`, `VaultManager`, `Member` | `inviteGuest()` | `{ email, targetVaultId?, shareLinkId?, expiresInDays }` |
| **Guests** | `POST /api/guest-invitations/accept` | Token Holder / Authenticated | `acceptGuestInvitation()` | Accepts invite and provisions/activates scoped `Guest` access |
| **Guests** | `DELETE /api/guest-invitations/{invitationId}` | Inviter / `SuperUser` | `revokeGuestInvitation()` | Marks invitation `Revoked` |
| **Threats** | `GET /api/threats/overview` | `SuperUser`, `SecurityAdmin`, `Auditor` | `getThreatOverview()` | Rules, recent `ThreatEvents`, high-risk users, locked accounts |
| **Threats** | `PUT /api/threats/rules/{ruleId}` | `SuperUser`, `SecurityAdmin` | `updateThreatRule()` | `{ points / baseScorePoints, isActive / isEnabled }` |
| **Audit** | `GET /api/audit-logs` | `SuperUser`, `SecurityAdmin`, `Auditor` | `getAuditLogs()` | Query params: `userId`, `action`, `outcome`, `search` |
| **Audit** | `POST /api/audit-logs/verify` | `SuperUser`, `SecurityAdmin`, `Auditor` | `verifyAuditChain()` | `{ isValid, tamperedLogId, totalChecked, message }` |
| **Outbox** | `GET /api/notifications` | All 6 roles | `getNotifications()` | Global security alerts for Admin/SuperUser; user alerts otherwise |
| **Sessions** | `GET /api/sessions` | Authenticated | `getMySessions()` | Active/past `UserSessions` for current user |
| **Sessions** | `DELETE /api/sessions/{sessionId}` | Authenticated (self or `SuperUser`) | `revokeSession()` | Sets `IsRevoked = 1` |
| **Settings** | `GET /api/settings` | `SuperUser` | `getSettings()` | All `SystemSettings` keys |
| **Settings** | `PUT /api/settings/{key}` | `SuperUser` | `updateSetting()` | `{ value }` -> validates datatype & audits change (`IsOverride`) |

> Note: Prototype-only helpers in `Frontend/js/api.js` (`simulateAttackDemo()`, `simulateTamperDemo()`, `restoreTamperDemo()`) exist strictly for local demonstration and must **never** be exposed as production `Fortress.Api` endpoints.

---

## 11. Frontend-to-Backend Integration Guide

Because every HTML screen and module (`Frontend/js/modules/*.js`) imports only from `Frontend/js/api.js`, swapping from `localStorage` mock execution to the real ASP.NET Core Web API requires edits in **one primary module (`api.js`) plus auth/session token storage (`auth.js`)**.

### 11.1 Integration Steps (`PLANNED`)
1. **Configure API Base URL & Mode Toggle:** Add `API_BASE_URL` (e.g., `https://localhost:7142/api` during dev) and `USE_MOCK_API = false` in a small config constant at the top of `Frontend/js/api.js`.
2. **Create a Central `apiRequest(path, options)` Helper:**
   ```js
   async function apiRequest(path, { method = "GET", body = null, headers = {}, isFormData = false } = {}) {
     const token = getSessionToken();
     const reqHeaders = { ...headers };
     if (token) reqHeaders["Authorization"] = `Bearer ${token}`;
     if (!isFormData && body !== null) reqHeaders["Content-Type"] = "application/json";

     const res = await fetch(`${API_BASE_URL}${path}`, {
       method,
       headers: reqHeaders,
       body: isFormData ? body : (body !== null ? JSON.stringify(body) : null)
     });

     if (res.status === 401) {
       clearSession();
       navigateTo("pages/auth/login.html");
       throw apiError(401, "UNAUTHORIZED", "Session expired. Please sign in again.");
     }

     const payload = res.headers.get("content-type")?.includes("application/json")
       ? await res.json()
       : null;

     if (!res.ok) {
       throw apiError(
         res.status,
         payload?.errorCode || "API_ERROR",
         payload?.message || `Request failed (${res.status})`,
         payload?.details || {}
       );
     }
     return payload;
   }
   ```
3. **File Upload & Download (`FormData` / `Blob`):**
   - `uploadFile()` and `uploadFileVersion()` send `FormData` (`isFormData: true`) without setting `Content-Type` manually so the browser sets the multipart boundary.
   - `downloadFile()` fetches binary data with `Authorization` header, converts `await res.blob()`, and triggers a safe object-URL download (`URL.createObjectURL`).
4. **Top Secret Step-Up Auth Header:** Once Decision #4 (Section 9.4) is finalized, either pass `X-StepUp-Otp` in headers on `Top Secret` vault/file requests or refresh/attach the 10-minute scoped token returned by `/api/auth/verify-otp`.
5. **ASP.NET Core CORS & JSON Serialization (`Program.cs`):**
   - Enable CORS policy for the local frontend origin (`http://127.0.0.1:5505` / `http://localhost:*`), allow `Authorization`, `Content-Type`, and `X-StepUp-Otp` headers.
   - Configure `JsonNamingPolicy.CamelCase` so ASP.NET Core JSON responses match `Frontend/js/api.js` properties (`userId`, `vaultId`, `threatScore`, `fileHashSha256`, `entryHash`, etc.).

---

## 12. Team Collaboration & GitHub Workflow

### 12.1 Branching & PR Rules
- **`main` is protected:** Never commit half-finished work or untested SQL/C# directly to `main`.
- **Branch naming:**
  - `feature/<module-name>` (e.g., `feature/api-auth-otp`, `feature/vault-file-endpoints`, `feature/sql-reconciliation`)
  - `fix/<issue-short>` (e.g., `fix/top-secret-check-constraint`)
  - `docs/<topic>`
- **Small, single-purpose PRs:** Every PR modifying shared contracts (`api.js`, `02_CreateTables.sql`, `IRepositories.cs`) requires review from at least one peer from the affected consumer layer (Backend + Frontend or DB + Backend).

### 12.2 Mandatory `.gitignore` (`IMPLEMENTED` at repo root)
[.gitignore](../.gitignore) is present in the repository root ignoring:
- `**/bin/`, `**/obj/`, `.vs/`, `*.user`, `*.suo`
- `Storage/` (never commit encrypted or test uploaded documents!)
- `**/appsettings.Development.json`, `**/appsettings.Local.json`, `.env`, `*.pfx`
- `node_modules/`, `.DS_Store`, `Thumbs.db`

### 12.3 Secrets & Configuration Hygiene
- **Never commit** SQL credentials, SMTP passwords, JWT signing keys, or AES master keys.
- Use `dotnet user-secrets` (`Fortress.Api`) or local environment variables (`FORTRESS_DB_CONN`, `FORTRESS_SMTP_PASS`). Commit only sanitized placeholders in `appsettings.json`.

---

## 13. Module Ownership Matrix

Fill in team member names once roles are assigned:

| Track / Owner (`[Assign Member]`) | Primary Directories / Files | Primary Responsibilities | Review Pair |
|---|---|---|---|
| **Database & SQL Lead** (`[Assign]`) | `Database/Scripts/01..08.sql`, ERD docs | Reconcile ERD vs `02_CreateTables.sql` (Section 7.2), SPs, triggers, views, indexes, seed script | Core/Data Lead |
| **Core & Data Access Lead** (`[Assign]`) | `Backend/Fortress.Core/`, `Backend/Fortress.Data/` | `User` OOP hierarchy, enums, exceptions, `CryptoHelper`, `DatabaseConnection`, all ADO.NET repositories | DB Lead / Services Lead |
| **Security & Services Lead** (`[Assign]`) | `Backend/Fortress.Services/` | `AccessGuard`, `AuthenticationService`, `OtpService`, `ThreatEngine`, `ThreatDecayService`, `AuditLogger`, `SmtpEmailSender` | API Lead |
| **Vault, File & Sharing Services + API Lead** (`[Assign]`) | `Backend/Fortress.Services/{Vaults,Files,Sharing}`, `Backend/Fortress.Api/` | `VaultService`, `FileService`, `ShareService`, Guest invites, ASP.NET Core controllers, middleware, Swagger/DTOs | Frontend Lead |
| **Frontend UI & Core App Owner** (`[Assign]`) | `Frontend/css/`, `Frontend/js/{app,auth,navigation,router,ui}.js`, `modules/{auth-pages,dashboards,users,vaults,files}.js` | Maintain design system tokens, auth/dashboard/user/vault/file screens | Frontend Security Owner |
| **Frontend Security, Sharing & Integration Owner** (`[Assign]`) | `Frontend/js/api.js`, `modules/{security,audit,sharing,guests,settings}.js`, `Backend/Fortress.Tests/` | Swap `api.js` mock calls to real `fetch()`, integration tests, xUnit suites, E2E verification | API Lead |

---

## 14. Build, Run & Testing Instructions

### 14.1 Running the Current Frontend Prototype (`IMPLEMENTED`)
> [!NOTE]
> Because `Frontend/` uses native ES6 modules (`<script type="module">`), opening `.html` via `file://` is blocked by browser CORS policies. Always serve `Frontend/` over HTTP.

1. Serve `Frontend/` with any static HTTP server (e.g., VS Code **Live Server**, `npx serve Frontend`, or Python `python -m http.server 5505` inside `Frontend/`).
2. Open `http://127.0.0.1:5505/index.html` (or `http://localhost:5505/index.html`).
3. Use built-in quick-role buttons on `index.html` or Sign In with the seeded demo credentials displayed on `pages/auth/login.html` (`246810` / `135790` / `654321` OTP codes in prototype mode).
4. **Verified Local Checks in This Repo State:** Link integrity (`30` HTML pages, `17` JS files, `0` broken references) and `8` end-to-end prototype workflow suites against `api.js` + `mock-data.js` passed prior to API migration.

### 14.2 Building & Running the Target Backend (`PLANNED` — Once Migrated)
1. **Provision Database:**
   - Ensure SQL Server (`.\SQLEXPRESS` or configured instance) is running.
   - From `Database/Scripts/`, run `sqlcmd -S ".\SQLEXPRESS" -E -C -b -i "RunAll.sql"` to execute all `Tables/`, `StoredProcedures/`, `Views/`, `Triggers/`, and `SeedData/` scripts in order.
2. **Configure Secrets (`Fortress.Api`):**
   - Set SQL connection string & SMTP/JWT secrets using `dotnet user-secrets set ...` in `Backend/Fortress.Api`.
   - Ensure `Storage/` exists outside git tracking.
3. **Build & Test:**
   ```powershell
   dotnet restore Backend\Fortress.sln
   dotnet build Backend\Fortress.sln
   dotnet test Backend\Fortress.sln
   dotnet run --project Backend\Fortress.Api
   ```
   *(If building `net8.0` on a machine with only `Microsoft.AspNetCore.App 10.0.x` installed, install the .NET 8 Hosting Bundle or enable `<RollForward>LatestMajor</RollForward>`.)*
4. **Required Verification Scenarios Before Submission:**
   - Registration -> `REGISTER` OTP -> Activation -> Login -> `LOGIN` OTP -> Role Dashboard redirect.
   - RBAC denial tests (`403`) across `Member`, `Guest`, `Auditor` calling admin/mutation APIs directly (bypassing UI).
   - `Top Secret` vault step-up verification enforcement.
   - Multi-version file upload, SHA-256 verification, soft delete, and blob download.
   - Expiring share link view-limit (`ViewsUsed == MaxViews`), `AllowDownload = false`, and `RequiresOtp = true` flows + Guest invitation accept/expiry.
   - Triggering threshold lock via simulated bad attempts -> verifying `Status = Locked` + revoked sessions -> admin unlock.
   - `AuditLog` full hash-chain verification (`POST /api/audit-logs/verify`) passing clean, then detecting single-row SQL tamper in test environment.

---

## 15. Final Consistency Checklist

Before tagging a milestone or merging integration branches into `main`, verify every item below:

- [x] **Locked Architecture & Schema Decisions:** All 5 items in Section 9.4 (`02_CreateTables.sql` + additive ERD columns, `40`/`70` threat limits + `5`-attempt `FailedLoginAttempts` cooldown, canonical `TopSecret` DB/C#/JSON value, 10-min `(SessionId, VaultId)` step-up token, and full Section 10 Web API parity) are verified and locked cleanly.
- [ ] **Theme Compliance:** All screens keep warm beige (`#F5F0E6` / `#EDE6D8`), frost light-blue (`#EBF5FC` / `#D9ECFA`), orange primary buttons (`#E86A24`), and soft charcoal text (`#2B3440`)—zero dark-mode or external UI frameworks.
- [ ] **No Fake Security:** Frontend menu hiding in `auth.js` is backed by identical enforcement in `AccessGuard` and SQL/API checks for every route.
- [ ] **Audit Hash Consistency:** Canonical SHA-256 input format in `AuditLogger` matches `02_CreateTables.sql` column lengths (`VARBINARY(32)`) and verification order (`LogId ASC`).
- [ ] **No Direct SQL in Controllers/UI:** Controllers call `Fortress.Services` interfaces only; services call `Fortress.Data` repositories only (`Microsoft.Data.SqlClient`, parameterized queries).
- [x] **Repo Hygiene (`.gitignore`):** Root `.gitignore` ignores `Storage/`, `bin/`, `obj/`, `.vs/`, `.mdf`/`.db`, and local secrets; keep secret hygiene verified before every commit.
- [ ] **Clean Test Run:** `dotnet test` passes with zero skipped critical security assertions, and all 30 frontend screens work end-to-end against `Fortress.Api` with `USE_MOCK_API = false`.
