namespace Fortress.Api.DTOs;

public record LoginRequest(string Email, string Password, string? DeviceName);

public record RegisterRequest(string FullName, string Email, string? Password = null);

public record SendOtpRequest(string? Purpose, int? UserId, string? Email, string? OtpChallengeToken = null);

public record VerifyOtpRequest(int? UserId, string? Email, string OtpCode, string Purpose, string? DeviceName, int? VaultId);

public record PasswordResetRequestDto(string Email);

public record PasswordResetConfirmDto(string Email, string OtpCode, string NewPassword);

public record BootstrapSuperUserRequest(string FullName, string SystemId, string Password, string? NotificationEmail = null);

public record SuperUserLoginRequest(string SystemId, string Password, string? DeviceName = null);

public record ChangeInitialPasswordRequest(string CurrentPassword, string NewPassword);

public record RegistrationStatusRequest(string? Email = null);

public record SetupRecoveryRequestDto(string Email);

public record SetupRecoveryVerifyDto(string Email, string OtpCode);

public record CompleteRegistrationDto(string? Email, string NewPassword, string? DeviceName = null);
