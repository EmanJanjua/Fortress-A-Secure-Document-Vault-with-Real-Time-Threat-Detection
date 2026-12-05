# Module 06 – Vault Management

**Single-File OOP Implementation:** `Module06_VaultManagement.cs`

## Contents
1. **Models:** `Vault`, `VaultAccess`
2. **DTOs:** `CreateVaultRequest`, `UpdateVaultRequest`, `GrantVaultAccessRequest`
3. **Interfaces:** `IVaultRepository`, `IVaultService`
4. **Repository:** `VaultRepository` (ADO.NET + `dbo.sp_CreateVault`, `MERGE dbo.VaultAccess`)
5. **Service:** `VaultService` (Vault CRUD, classification rules, owner/admin checks, ACL grant/revoke, `TopSecret` step-up gate)
6. **Controller:** `VaultsController` (`GET/POST /api/vaults`, `GET/PUT /api/vaults/{vaultId}`, `GET/POST/DELETE /api/vaults/{vaultId}/access`)

## Database Scripts Used
- `Database/Tables/05_Vaults.sql` (`CK_Vaults_Classification` -> `Normal`, `Confidential`, `TopSecret`)
- `Database/Tables/06_VaultAccess.sql`
- `Database/StoredProcedures/03_VaultAndFileProcedures.sql` (`dbo.sp_CreateVault`)
- `Database/Views/02_VaultAndShareViews.sql` (`dbo.vw_VaultActivity`)
