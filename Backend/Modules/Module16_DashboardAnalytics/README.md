# Module 16 – Dashboard & Analytics

**Single-File Basic OOP Implementation:** `Module16_DashboardAnalytics.cs`

## Contents
- `SecurityAnalyticsSummary` — carries the 4 required security metrics from PDF Page 11 (`FailedLoginsCount`, `LockedAccountsCount`, highest threat-score user, and highest suspicious activity day).
- `ThreatAnalyticsCalculator` — beginner-friendly SQL queries (`COUNT`, `GROUP BY`, `ORDER BY`) and CSV report generator (`BuildAnalyticsCsv`).

## Database Tables & Views Used
- `dbo.LoginAttempts`, `dbo.ThreatEvents`, `dbo.Users`, `dbo.vw_ThreatDashboard`
