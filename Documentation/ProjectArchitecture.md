# Fortress Project Architecture

## 1. Component Separation
| Layer | Folder | Technology | Responsibility |
|---|---|---|---|
| **Presentation (Frontend)** | `Frontend/` | HTML5, CSS3, Vanilla JS | UI screens (`30` views), client validation, `fetch()` calls via `js/api.js` |
| **Application (Backend)** | `Backend/` | C# 12, .NET 8 Web API, ADO.NET | Authentication, RBAC checks, threat scoring, SHA-256 hash chain, SQL queries |
| **Persistence (Database)** | `Database/` | Microsoft SQL Server | `18` relational tables, FKs, checks, `10` SPs, `4` views, `3` triggers, seed data |

## 2. Backend Modular Design (`Backend/Modules/`)
- Each feature module resides in its own numbered folder (`Module01_UserRoleManagement/`, etc.) with separate files for `Models/`, `Factories/`, `DTOs/`, `Interfaces/`, `Repositories/`, `Services/`, `Controllers/`, and `README.md`.
- Modules communicate across boundaries strictly through `Backend/Shared/Contracts/` interfaces to avoid circular project references.
