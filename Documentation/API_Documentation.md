# Fortress API Documentation

Base URL (local development): `http://localhost:5000` (or assigned ASP.NET Core launch port)

## Health
- `GET /api/health` — Public API + SQL Server connectivity check.

## Module 01: User & Role Management (`[RequireAuth]`)
- `GET /api/users` — List users (`USER_MANAGE`, `USER_LOCK`, or `VaultManager`; security fields masked unless `SuperUser` or `SecurityAdmin`).
- `GET /api/users/{userId}` — Fetch user profile details (self or `USER_MANAGE`).
- `POST /api/users` — Create new user (`USER_MANAGE`; returns `201 Created`, or `409 CONFLICT` on duplicate email).
- `PUT /api/users/{userId}` — Update user details/role (`USER_MANAGE`; blocks demoting `SuperUser`; requires `ROLE_CHANGE` + Step-Up OTP for role changes).
- `PUT /api/users/me` — Update currently signed-in user's `FullName`.
- `POST /api/users/{userId}/lock` — Lock non-system user & revoke active sessions (`USER_LOCK`).
- `POST /api/users/{userId}/unlock` — Unlock user, clear login cooldown, optionally reset `ThreatScore` (`USER_UNLOCK`).
- `GET /api/roles/matrix` — Return all roles, permissions, and `RolePermissions` map (`USER_MANAGE`).

## Module 05: Access Control (`AccessGuard`)
- Enforces the 9-stage authorization pipeline across all authenticated controllers/services (account status, lock state, guest expiry, RBAC `dbo.sp_GetUserPermissions`, per-vault `dbo.VaultAccess`, `TopSecret` step-up verification, `ShareLink` limits, and critical threat score block).

## Module 06: Vault Management (`[RequireAuth]`)
- `GET /api/vaults` — List active vaults accessible to the caller (all vaults for `SuperUser`).
- `GET /api/vaults/{vaultId}` — Fetch vault details and caller's effective `myAccess` permissions.
- `POST /api/vaults` — Create a new vault (`VAULT_CREATE`; calls `dbo.sp_CreateVault` and auto-grants owner ACL).
- `PUT /api/vaults/{vaultId}` — Update vault metadata/classification/status (owner or `SuperUser`).
- `GET /api/vaults/{vaultId}/access` — List per-user `VaultAccess` grants for a vault (owner or `SuperUser`).
- `POST /api/vaults/{vaultId}/access` — Grant or update `CanView`, `CanDownload`, `CanUpload`, `CanShare`, and optional `ExpiresAt`.
- `DELETE /api/vaults/{vaultId}/access/{targetUserId}` — Revoke a user's `VaultAccess` entry.

## Module 07: File Management (`[RequireAuth]`)
- `GET /api/vaults/{vaultId}/files` — List active files in a vault (`X-StepUp-Otp` or active 10-minute session grant required for `TopSecret`).
- `POST /api/vaults/{vaultId}/files` — Multipart upload (extension whitelist, 25 MB max, magic-byte validation, SHA-256 hash, `dbo.sp_UploadFileMetadata`, compensation cleanup on SQL failure).
- `GET /api/files/{fileId}` — Fetch file metadata and version list (`FILE_VIEW`).
- `PUT /api/files/{fileId}` — Rename / update file metadata (`FILE_UPLOAD`).
- `GET /api/files/{fileId}/download` — Stream download after anti-path-traversal and SHA-256 integrity checks (`FILE_DOWNLOAD`).
- `DELETE /api/files/{fileId}` — Soft-delete file (`Status = 'Deleted'`) while preserving audit/version history.
- `POST /api/files/{fileId}/versions` — Upload a new version (`FileVersions` hook).
