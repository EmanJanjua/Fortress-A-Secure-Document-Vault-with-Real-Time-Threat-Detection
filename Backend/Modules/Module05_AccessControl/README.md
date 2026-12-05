# Module 05 – Access Control (`AccessGuard`)

**Single-File OOP Implementation:** `Module05_AccessControl.cs`

## Contents
- `VaultAccessContext` — carries `VaultId`, `RequestedAction` (`VIEW`, `DOWNLOAD`, `UPLOAD`, `SHARE`), and `IsOtpVerifiedForTopSecret`.
- `AccessGuard` (implements `IAccessGuard`) — runs the 9-stage authorization pipeline:
  1. Authenticated user check
  2. Account status check (`PendingVerification`, `Frozen`, `Disabled`)
  3. Account lock check (`AccountLockedException`)
  4. Guest expiry check
  5. RBAC role permission check (`dbo.sp_GetUserPermissions`)
  6. Per-vault ACL check (`dbo.VaultAccess` flags + `ExpiresAt`)
  7. `TopSecret` vault fresh OTP / 10-minute session step-up check
  8. Share-link expiry & view-limit check (`IShareLinkCheck`)
  9. Critical threat score threshold check (`ThreatScore >= 70`)
  - Every decision is recorded via `IAuditLogger` (`Allowed` / `Denied`).

## Database Tables & Stored Procedures Used
- `dbo.RolePermissions`, `dbo.Permissions`, `dbo.sp_GetUserPermissions`
- `dbo.VaultAccess`, `dbo.Vaults`, `dbo.UserSessions`, `dbo.AuditLog`
