-- ============================================================================
-- SCRIPT 01: CreateDatabase.sql
-- PROJECT: Fortress - Secure Document Vault with Threat Detection
-- DESCRIPTION: Initializes the FortressDB database.
-- ============================================================================

IF NOT EXISTS (SELECT name FROM sys.databases WHERE name = N'FortressDB')
BEGIN
    CREATE DATABASE FortressDB;
    PRINT 'Database FortressDB created successfully.';
END
ELSE
BEGIN
    PRINT 'Database FortressDB already exists.';
END
GO

USE FortressDB;
GO

-- Enable Read Committed Snapshot for high concurrency and lock prevention
ALTER DATABASE FortressDB SET READ_COMMITTED_SNAPSHOT ON WITH ROLLBACK IMMEDIATE;
GO
