namespace Fortress.Api.DTOs;

public record CreateShareLinkRequest(int FileId, int DurationMinutes = 10, int MaxViews = 1, bool AllowDownload = true, bool RequiresOtp = true, string? StepUpOtp = null);

public record AccessSharedFileRequest(string RawToken, bool ConsumeView = true);

public record InviteGuestRequest(int FileId, string GuestEmail, int DurationMinutes = 60, int MaxViews = 3, string? StepUpOtp = null);

public record AcceptGuestInvitationRequest(string RawToken, string FullName, string Password, string? DeviceName = null);

public record UpdateSettingRequest(string Value);
