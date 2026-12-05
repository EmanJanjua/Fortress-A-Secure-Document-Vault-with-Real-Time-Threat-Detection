-- ============================================================================
-- STORED PROCEDURE: OTP Verification
-- MODULE: Module03_OTPVerification
-- ============================================================================

USE FortressDB;
GO

CREATE OR ALTER PROCEDURE dbo.sp_VerifyOtp
    @UserId           INT,
    @Purpose          NVARCHAR(30),
    @ProvidedCodeHash VARBINARY(32),
    @IsValid          BIT OUTPUT,
    @FailureReason    NVARCHAR(100) OUTPUT
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;

    SET @IsValid = 0;
    SET @FailureReason = NULL;

    DECLARE @OtpId     INT;
    DECLARE @CodeHash  VARBINARY(32);
    DECLARE @ExpiresAt DATETIME2;
    DECLARE @Attempts  INT;
    DECLARE @IsUsed    BIT;

    SELECT TOP 1
        @OtpId     = OtpId,
        @CodeHash  = CodeHash,
        @ExpiresAt = ExpiresAt,
        @Attempts  = Attempts,
        @IsUsed    = IsUsed
    FROM dbo.OtpCodes
    WHERE UserId = @UserId AND Purpose = @Purpose AND IsUsed = 0
    ORDER BY CreatedAt DESC;

    IF @OtpId IS NULL
    BEGIN
        SET @FailureReason = 'No active OTP found for this operation.';
        RETURN;
    END

    IF @ExpiresAt < SYSUTCDATETIME()
    BEGIN
        SET @FailureReason = 'OTP has expired.';
        RETURN;
    END

    IF @Attempts >= 3
    BEGIN
        SET @FailureReason = 'Maximum OTP verification attempts exceeded.';
        RETURN;
    END

    IF @CodeHash = @ProvidedCodeHash
    BEGIN
        BEGIN TRANSACTION;
        UPDATE dbo.OtpCodes
        SET IsUsed = 1
        WHERE OtpId = @OtpId;

        -- Activate account if verifying initial registration
        IF @Purpose = 'REGISTER'
        BEGIN
            UPDATE dbo.Users
            SET Status = 'Active', UpdatedAt = SYSUTCDATETIME()
            WHERE UserId = @UserId AND Status = 'PendingVerification';
        END

        COMMIT TRANSACTION;
        SET @IsValid = 1;
    END
    ELSE
    BEGIN
        UPDATE dbo.OtpCodes
        SET Attempts = Attempts + 1
        WHERE OtpId = @OtpId;

        SET @FailureReason = 'Incorrect OTP code.';
    END
END;
GO
