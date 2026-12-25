# Module 11 – Threat Detection
**Author / Contributor:** Zunaisha Tahir
**Single-File Basic OOP Implementation:** `Module11_ThreatDetection.cs`

## Contents
- `ThreatDetector` — beginner-friendly detector checking:
  - `IsUnusualHour` — logins outside normal business hours
  - `HasExcessDownloads` — more than 5 file downloads within 2 minutes (`EXCESS_DOWNLOAD`)
  - `IsUnrecognizedDevice` — logins from an unseen device name (`NEW_DEVICE`)

## Database Tables & Views Used
- `dbo.ThreatEvents`, `dbo.AuditLog`, `dbo.LoginAttempts`, `dbo.vw_ThreatDashboard`
