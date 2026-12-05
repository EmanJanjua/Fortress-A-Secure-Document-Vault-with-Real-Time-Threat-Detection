# Module 07 – File Management

**Single-File OOP Implementation:** `Module07_FileManagement.cs`

## Contents
1. **Model:** `VaultFile`
2. **DTO:** `UpdateFileMetadataRequest`
3. **Interfaces:** `IFileRepository`, `IFileService`
4. **Repository:** `FileRepository` (ADO.NET + `dbo.sp_UploadFileMetadata`, `dbo.Files`, `dbo.FileVersions`)
5. **Service:** `FileService` (extension whitelist, 25 MB limit, magic-byte signature validation, SHA-256 checksum computation & constant-time download verification, path-traversal block, compensation cleanup on SQL failure, soft delete)
6. **Controller:** `FilesController` (`GET/POST /api/vaults/{vaultId}/files`, `GET/PUT/DELETE /api/files/{fileId}`, `GET /api/files/{fileId}/download`, `POST /api/files/{fileId}/versions`)

## Database Scripts Used
- `Database/Tables/07_Files.sql` (`CK_Files_SizeBytes`, `CK_Files_Status`)
- `Database/Tables/08_FileVersions.sql`
- `Database/StoredProcedures/03_VaultAndFileProcedures.sql` (`dbo.sp_UploadFileMetadata`)
