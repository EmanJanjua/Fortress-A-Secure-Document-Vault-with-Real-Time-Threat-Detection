-- ============================================================================
-- STORED PROCEDURES: Threat Scoring & Decay
-- MODULES: Module11_ThreatDetection, Module12_ThreatScoring
-- ============================================================================

USE FortressDB;
GO

-- 1. sp_RecalculateThreat
CREATE OR ALTER PROCEDURE dbo.sp_RecalculateThreat
    @UserId         INT,
    @NewThreatScore INT OUTPUT
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @CurrentScore INT;
    SELECT @CurrentScore = ThreatScore FROM dbo.Users WHERE UserId = @UserId;

    IF @CurrentScore > 100 SET @CurrentScore = 100;
    IF @CurrentScore < 0   SET @CurrentScore = 0;

    SET @NewThreatScore = @CurrentScore;

    -- Lock non-system account automatically when ThreatScore >= 70
    IF @CurrentScore >= 70
    BEGIN
        IF NOT EXISTS (SELECT 1 FROM dbo.Users WHERE UserId = @UserId AND IsSystemAccount = 1)
        BEGIN
            UPDATE dbo.Users
            SET Status = 'Locked', UpdatedAt = SYSUTCDATETIME()
            WHERE UserId = @UserId AND Status <> 'Locked';
        END
    END
END;
GO

-- 2. sp_DecayThreatScores
CREATE OR ALTER PROCEDURE dbo.sp_DecayThreatScores
    @DecayPoints          INT = 5,
    @CleanIntervalMinutes INT = 60,
    @DecayedCount         INT OUTPUT
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @ThresholdTime DATETIME2 = DATEADD(MINUTE, -@CleanIntervalMinutes, SYSUTCDATETIME());

    UPDATE U
    SET U.ThreatScore = CASE
                            WHEN U.ThreatScore - @DecayPoints < 0 THEN 0
                            ELSE U.ThreatScore - @DecayPoints
                        END,
        U.UpdatedAt   = SYSUTCDATETIME()
    FROM dbo.Users U
    WHERE U.ThreatScore > 0
      AND U.Status <> 'Locked'
      AND U.IsSystemAccount = 0
      AND NOT EXISTS (
          SELECT 1
          FROM dbo.ThreatEvents TE
          WHERE TE.UserId = U.UserId
            AND TE.CreatedAt >= @ThresholdTime
      );

    SET @DecayedCount = @@ROWCOUNT;
END;
GO
