# Module 10 – Guest Management
**Author / Contributor:** Zunaisha Tahir
**Single-File Basic OOP Implementation:** `Module10_GuestManagement.cs`

## Contents
- `GuestExpiryManager` — beginner-friendly helper class managing temporary external Guest lifecycles:
  - Computes scoped Guest expiry timestamps
  - Checks whether a Guest account has passed its access window
  - Automatically expires overdue Guest accounts in `dbo.Users` (`Status = 'Expired'`)

## Database Tables Used
- `dbo.GuestInvitations`, `dbo.Users`, `dbo.VaultAccess`
