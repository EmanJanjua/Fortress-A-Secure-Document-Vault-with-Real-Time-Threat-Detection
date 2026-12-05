# Fortress — Secure Document Vault with Real-Time Threat Detection

A three-tier university OOP & Database Systems project structured with strict separation between **Frontend**, **Backend**, and **Database**.

## Repository Structure
- **`Frontend/`** — HTML5, CSS3, and Vanilla JavaScript (`index.html`, `pages/`, `css/`, `js/`)
- **`Backend/`** — C# 12 / .NET 8 ASP.NET Core Web API with modular OOP folders (`Modules/Module01_UserRoleManagement/`, `Shared/`, `Fortress.Api/`, `Fortress.Tests/`) and ADO.NET repositories
- **`Database/`** — Microsoft SQL Server scripts separated into `Scripts/`, `Tables/`, `StoredProcedures/`, `Views/`, `Triggers/`, `SeedData/`, `Migrations/`, and `ERD/`
- **`Documentation/`** — Architecture, API reference, implementation guide, and module-by-module teacher evaluation notes

## Three-Layer Communication
```text
Frontend (HTML / CSS / JS)  --HTTP / Fetch JSON-->  Backend (.NET 8 Web API)  --ADO.NET-->  Database (SQL Server)
```
The browser never connects directly to SQL Server, and zero `.sql` scripts are mixed inside `Backend/`.

## Quick Start
1. **Database:** `cd Database\Scripts` and run `sqlcmd -S ".\SQLEXPRESS" -E -C -b -i "RunAll.sql"`
2. **Backend:** `dotnet run --project Backend\Fortress.Api`
3. **Frontend:** Serve `Frontend/` over HTTP (for example via local static server) and open `index.html`.
