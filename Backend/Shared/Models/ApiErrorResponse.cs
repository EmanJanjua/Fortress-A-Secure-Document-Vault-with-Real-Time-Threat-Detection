namespace Fortress.Shared.Models;

/// <summary>
/// Canonical API error response matching the Frontend apiError(status, errorCode, message, details) contract.
/// </summary>
public record ApiErrorResponse(int Status, string ErrorCode, string Message, object? Details = null);
