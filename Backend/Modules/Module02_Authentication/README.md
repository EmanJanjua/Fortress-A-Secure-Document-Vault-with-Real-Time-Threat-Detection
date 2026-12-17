# Module 02 – Authentication

**Single-File Basic OOP Implementation:** `Module02_Authentication.cs`

## Contents
- `LoginWorkflowResult` — carries user identity, role ID, role name, and target dashboard path after Step 1 login.
- `AuthenticationWorkflow` — beginner-friendly validation and routing helpers for:
  - Registration input validation
  - Login status checks (locked, cooldown, pending verification, disabled, guest expiry)
  - Salted PBKDF2 password verification
  - Role-specific dashboard route mapping (matching all 6 roles in the PDF workflow)

## Database Tables Used
- `dbo.Users`, `dbo.LoginAttempts`, `dbo.UserSessions`
