namespace Fortress.Api.DTOs;

public record CreateUserRequest(string FullName, string Email, string Password, int RoleId, DateTime? ExpiryDate);

public record UpdateUserRequest(string FullName, int RoleId, string Status, DateTime? ExpiryDate, string? StepUpOtp);

public record UpdateProfileRequest(string FullName);

public record LockUserRequest(string? Reason);

public record UnlockUserRequest(bool ResetThreatScore = true);

public record CreateVaultRequest(string Name, string? Description, string Classification);

public record UpdateVaultRequest(string Name, string? Description, string Classification, bool IsActive);

public record GrantVaultAccessRequest(int UserId, bool CanView, bool CanDownload, bool CanUpload, bool CanShare, DateTime? ExpiresAt);

public record UpdateFileMetadataRequest(string FileName);
