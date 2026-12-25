# Module 09 – Secure File Sharing
**Author / Contributor:** Zunaisha Tahir
**Single-File Basic OOP Implementation:** `Module09_SecureFileSharing.cs`

## Contents
- `GeneratedShareToken` — pairs one-time raw URL token with its SHA-256 hash stored in SQL Server.
- `ShareLinkRules` — beginner-friendly helper methods for:
  - Validating share link lifetime (`1 min` to `30 days`) and max view limit (`1..1000`)
  - Computing status labels (`Active`, `Expired`, `Exhausted`, `Revoked`) matching PDF Page 7 limits.

## Database Tables & Stored Procedures Used
- `dbo.ShareLinks`, `dbo.vw_ActiveShareLinks`, `dbo.sp_IncrementShareLinkView`
