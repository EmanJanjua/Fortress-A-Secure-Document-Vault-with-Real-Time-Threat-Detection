# Fortress Frontend

Static web client built strictly with **HTML5**, **CSS3**, and **Vanilla JavaScript** (`ES Modules`). Zero C# code or `.sql` database scripts exist inside `Frontend/`.

## Folder Layout
- `index.html` — welcome screen & prototype role/login entry
- `css/` — design tokens (`theme.css`), layout, forms, tables, and per-page stylesheets (`css/pages/`)
- `js/` — shared API client (`api.js`), router (`router.js`), navigation (`navigation.js`), UI helpers (`ui.js`), auth helper (`auth.js`), mock fallback (`mock-data.js`), and module scripts inside `js/modules/`
- `pages/` — `29` HTML screens organized by module (`auth/`, `dashboards/`, `users/`, `vaults/`, `files/`, `sharing/`, `guests/`, `security/`, `audit/`, `settings/`)

> **Path Note:** Keep `pages/`, `css/`, and `js/` names unchanged because all 29 HTML pages and `js/router.js` use relative paths (`../../css/...`, `../../js/...`, and `/pages/` checks).

## Communication With Backend
The Frontend calls the ASP.NET Core Web API (`Backend/Fortress.Api`) over HTTP (`fetch()` in `js/api.js`) and never connects directly to SQL Server.
