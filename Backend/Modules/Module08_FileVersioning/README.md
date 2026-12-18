# Module 08 – File Versioning

**Single-File Basic OOP Implementation:** `Module08_FileVersioning.cs`

## Contents
- `FileVersionSummary` — readable revision metadata (`VersionNumber`, `SizeBytes`, `FileHashHex`, `UploadedBy`, `UploadedAt`).
- `FileVersioningHelper` — beginner-friendly helper methods for:
  - Calculating the next immutable `VersionNumber`
  - Finding a requested historical version
  - Verifying SHA-256 checksum integrity before download

## Database Tables Used
- `dbo.FileVersions`, `dbo.Files`
