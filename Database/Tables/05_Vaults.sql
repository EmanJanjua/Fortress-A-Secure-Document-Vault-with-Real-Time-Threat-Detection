-- ============================================================================
-- TABLE 05: dbo.Vaults
-- MODULE: Module06_VaultManagement
-- DESCRIPTION: Logical secure containers classified as Normal, Confidential,
--              or TopSecret.
-- ============================================================================

USE FortressDB;
GO

IF OBJECT_ID('dbo.Vaults', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.Vaults
    (
        VaultId        INT IDENTITY(1,1) NOT NULL,
        Name           NVARCHAR(100)     NOT NULL,
        Description    NVARCHAR(500)     NULL,
        Classification NVARCHAR(20)      NOT NULL,
        OwnerId        INT               NOT NULL,
        IsActive       BIT               NOT NULL DEFAULT 1,
        CreatedAt      DATETIME2         NOT NULL DEFAULT SYSUTCDATETIME(),
        UpdatedAt      DATETIME2         NULL,
        CONSTRAINT PK_Vaults PRIMARY KEY CLUSTERED (VaultId)
    );
    PRINT 'Table dbo.Vaults created.';
END
GO

IF NOT EXISTS (SELECT 1 FROM sys.foreign_keys WHERE name = 'FK_Vaults_Owner')
    ALTER TABLE dbo.Vaults ADD CONSTRAINT FK_Vaults_Owner
    FOREIGN KEY (OwnerId) REFERENCES dbo.Users(UserId);

IF NOT EXISTS (SELECT 1 FROM sys.check_constraints WHERE name = 'CK_Vaults_Classification')
    ALTER TABLE dbo.Vaults ADD CONSTRAINT CK_Vaults_Classification
    CHECK (Classification IN ('Normal', 'Confidential', 'TopSecret'));
GO
