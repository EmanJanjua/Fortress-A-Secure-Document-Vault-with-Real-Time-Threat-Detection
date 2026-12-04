namespace Fortress.Api.DTOs;

public record LoginRequest(string Email, string Password, string? DeviceName);

public record RegisterRequest(string FullName, string Email, string Password);

public record SendOtpRequest(string? Purpose, int? UserId, string? Email);

public record VerifyOtpRequest(int? UserId, string? Email, string OtpCode, string Purpose, string? DeviceName, int? VaultId);

public record PasswordResetRequestDto(string Email);

public record PasswordResetConfirmDto(string Email, string OtpCode, string NewPassword);

public record ApiErrorResponse(int Status, string ErrorCode, string Message, object? Details = null);
