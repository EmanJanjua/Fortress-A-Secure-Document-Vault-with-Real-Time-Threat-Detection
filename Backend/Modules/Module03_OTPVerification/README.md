# Module 03 – OTP Verification

**Single-File Basic OOP Implementation:** `Module03_OTPVerification.cs`

## Contents
- `GeneratedOtpPayload` — holds a 6-digit OTP code, random salt, hashed code, and expiry time.
- `OtpVerificationRules` — beginner-friendly static helper methods for:
  - Creating salted 6-digit OTPs
  - Checking user eligibility by `AccountStatus` and `OtpPurpose` (`REGISTER`, `LOGIN`, `RESET`, `SENSITIVE_ACTION`)
  - Enforcing resend cooldown and hourly send limits
  - Constant-time hash comparison

## Database Tables & Stored Procedures Used
- `dbo.OtpCodes`, `dbo.sp_VerifyOtp`
