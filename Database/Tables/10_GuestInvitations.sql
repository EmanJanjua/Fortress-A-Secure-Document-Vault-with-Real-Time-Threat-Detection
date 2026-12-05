-- ============================================================================
-- TABLE 10: dbo.GuestInvitations
-- MODULE: Module10_GuestManagement
-- DESCRIPTION: Tracks invitations sent to temporary external Guests.
-- ============================================================================

USE FortressDB;
GO

IF OBJECT_ID('dbo.GuestInvitations', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.GuestInvitations
    (
        InvitationId INT IDENTITY(1,1) NOT NULL,
        LinkId       INT               NOT NULL,
        GuestEmail   NVARCHAR(254)     NOT NULL,
        GuestUserId  INT               NULL,
        InvitedAt    DATETIME2         NOT NULL DEFAULT SYSUTCDATETIME(),
        AcceptedAt   DATETIME2         NULL,
        Status       NVARCHAR(20)      NOT NULL DEFAULT 'Pending',
        CONSTRAINT PK_GuestInvitations PRIMARY KEY CLUSTERED (InvitationId)
    );
    PRINT 'Table dbo.GuestInvitations created.';
END
GO

IF NOT EXISTS (SELECT 1 FROM sys.foreign_keys WHERE name = 'FK_GuestInvitations_ShareLinks')
    ALTER TABLE dbo.GuestInvitations ADD CONSTRAINT FK_GuestInvitations_ShareLinks
    FOREIGN KEY (LinkId) REFERENCES dbo.ShareLinks(LinkId) ON DELETE CASCADE;

IF NOT EXISTS (SELECT 1 FROM sys.foreign_keys WHERE name = 'FK_GuestInvitations_GuestUser')
    ALTER TABLE dbo.GuestInvitations ADD CONSTRAINT FK_GuestInvitations_GuestUser
    FOREIGN KEY (GuestUserId) REFERENCES dbo.Users(UserId);

IF NOT EXISTS (SELECT 1 FROM sys.check_constraints WHERE name = 'CK_GuestInvitations_Status')
    ALTER TABLE dbo.GuestInvitations ADD CONSTRAINT CK_GuestInvitations_Status
    CHECK (Status IN ('Pending', 'Accepted', 'Revoked'));
GO
