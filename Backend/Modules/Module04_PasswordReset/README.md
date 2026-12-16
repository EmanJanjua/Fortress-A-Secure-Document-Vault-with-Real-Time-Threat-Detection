# Module 04 – Password Reset

**Single-File Basic OOP Implementation:** `Module04_PasswordReset.cs`

## Contents
- `PasswordCredentialPair` — holds new `PasswordHash` and `Salt` bytes.
- `PasswordResetHelper` — beginner-friendly helper that validates minimum password length (`>= 8`) and generates fresh PBKDF2-HMAC-SHA512 salted credentials when confirming a `RESET` OTP.

## Workflow Followed (PDF Page 5 & 11)
1. User requests reset OTP by email (`POST /api/auth/password-reset/request`).
2. User confirms `RESET` OTP + new password (`POST /api/auth/password-reset/confirm`).
3. New salt + hash saved, failed login cooldown cleared, and all active sessions revoked.
