-- ============================================================================
-- SEED 02: ThreatRules & SystemSettings
-- MODULES: Module12_ThreatScoring, Module17_SystemConfiguration
-- ============================================================================

USE FortressDB;
GO

SET NOCOUNT ON;

-- 1. Threat scoring rules
MERGE dbo.ThreatRules AS target
USING (VALUES
    ('WRONG_PASSWORD',  10, 1, 'Incorrect password entered during authentication'),
    ('WRONG_OTP',       15, 1, 'Incorrect OTP code entered'),
    ('UNUSUAL_HOUR',    10, 1, 'Login activity outside normal business hours'),
    ('EXCESS_DOWNLOAD', 25, 1, 'More than 5 file downloads in 2 minutes'),
    ('ACCESS_DENIED',    5, 1, 'Authorization check failed in AccessGuard'),
    ('NEW_DEVICE',      10, 1, 'Login from an unrecognized device or IP'),
    ('EXPIRED_SHARE',   10, 1, 'Attempted access to an expired or exhausted share link')
) AS source (EventType, Points, IsEnabled, Description)
ON (target.EventType = source.EventType)
WHEN NOT MATCHED THEN
    INSERT (EventType, Points, IsEnabled, Description, UpdatedAt)
    VALUES (source.EventType, source.Points, source.IsEnabled, source.Description, SYSUTCDATETIME())
WHEN MATCHED THEN
    UPDATE SET Points = source.Points, Description = source.Description, UpdatedAt = SYSUTCDATETIME();

PRINT 'ThreatRules seeded successfully.';
GO

-- 2. System configuration policies
MERGE dbo.SystemSettings AS target
USING (VALUES
    ('OTP_EXPIRY_MINUTES',            '5',  'OTP validity duration in minutes'),
    ('OTP_MAX_ATTEMPTS',              '3',  'Maximum invalid verification attempts allowed per OTP'),
    ('OTP_RESEND_COOLDOWN',           '60', 'Cooldown in seconds required before requesting a new OTP'),
    ('THREAT_SUSPICIOUS_LIMIT',       '40', 'Threshold at which user requires step-up verification'),
    ('THREAT_CRITICAL_LIMIT',         '70', 'Threshold at which user account is locked automatically'),
    ('SHARE_LINK_DURATION',           '10', 'Default lifetime for temporary share links in minutes'),
    ('MAX_FAILED_LOGIN_ATTEMPTS',     '5',  'Consecutive wrong passwords before temporary login cooldown'),
    ('FAILED_LOGIN_COOLDOWN_MINUTES', '15', 'Temporary login lockout duration in minutes after max failed passwords')
) AS source (SettingKey, SettingValue, Description)
ON (target.SettingKey = source.SettingKey)
WHEN NOT MATCHED THEN
    INSERT (SettingKey, SettingValue, Description, UpdatedAt)
    VALUES (source.SettingKey, source.SettingValue, source.Description, SYSUTCDATETIME());

PRINT 'SystemSettings seeded successfully.';
GO
