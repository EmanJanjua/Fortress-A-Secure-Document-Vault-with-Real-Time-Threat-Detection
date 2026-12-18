using Fortress.Core.Interfaces;
using Fortress.Core.Models.Domain;
using Fortress.Modules.Module01_UserRoleManagement;
using Fortress.Shared.Constants;
using Fortress.Shared.Enums;
using Fortress.Shared.Exceptions;
using Fortress.Shared.Models;
using Fortress.Shared.Utilities;
using System.Text.Json;

namespace Fortress.Api.Middleware;

public static class HttpContextAuthExtensions
{
    public const string UserItemKey = SecurityDefaults.CurrentUserItemKey;
    public const string SessionItemKey = SecurityDefaults.CurrentSessionItemKey;

    public static User? GetCurrentUser(this HttpContext ctx) =>
        ctx.Items.TryGetValue(UserItemKey, out var u) ? u as User : null;

    public static UserSession? GetCurrentSession(this HttpContext ctx) =>
        ctx.Items.TryGetValue(SessionItemKey, out var s) ? s as UserSession : null;
}

/// <summary>
/// Translates domain/security exceptions into the canonical Frontend apiError envelope.
/// </summary>
public class ApiExceptionMiddleware
{
    private readonly RequestDelegate _next;
    private static readonly JsonSerializerOptions JsonOpts = new() { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };

    public ApiExceptionMiddleware(RequestDelegate next) => _next = next;

    public async Task InvokeAsync(HttpContext context)
    {
        try
        {
            await _next(context);
        }
        catch (AccountLockedException ex)
        {
            await WriteError(context, StatusCodes.Status423Locked, "ACCOUNT_LOCKED", ex.Message,
                new { ex.UserId, ex.ThreatScore, ex.LockoutExpiresAt });
        }
        catch (AccessDeniedException ex)
        {
            await WriteError(context, StatusCodes.Status403Forbidden, "ACCESS_DENIED", ex.Message,
                new { ex.RequiredPermission, ex.Resource });
        }
        catch (OtpExpiredException ex)
        {
            await WriteError(context, StatusCodes.Status401Unauthorized, "OTP_EXPIRED", ex.Message);
        }
        catch (OtpInvalidException ex)
        {
            await WriteError(context, StatusCodes.Status401Unauthorized, "OTP_INVALID", ex.Message,
                new { ex.AttemptsRemaining });
        }
        catch (FileValidationException ex)
        {
            await WriteError(context, StatusCodes.Status400BadRequest, "VALIDATION_ERROR", ex.Message,
                new { ex.FileName });
        }
        catch (ArgumentException ex)
        {
            await WriteError(context, StatusCodes.Status400BadRequest, "VALIDATION_ERROR", ex.Message);
        }
        catch (FortressException ex)
        {
            await WriteError(context, StatusCodes.Status400BadRequest, "FORTRESS_ERROR", ex.Message);
        }
        catch (FileNotFoundException ex)
        {
            await WriteError(context, StatusCodes.Status404NotFound, "FILE_NOT_FOUND", ex.Message);
        }
        catch (KeyNotFoundException ex)
        {
            await WriteError(context, StatusCodes.Status404NotFound, "NOT_FOUND", ex.Message);
        }
        catch (Exception)
        {
            await WriteError(context, StatusCodes.Status500InternalServerError, "INTERNAL_ERROR", "An unexpected server error occurred.");
        }
    }

    private static async Task WriteError(HttpContext context, int statusCode, string errorCode, string message, object? details = null)
    {
        context.Response.StatusCode = statusCode;
        context.Response.ContentType = "application/json";
        var payload = new ApiErrorResponse(statusCode, errorCode, message, details ?? new { });
        await context.Response.WriteAsync(JsonSerializer.Serialize(payload, JsonOpts));
    }
}

/// <summary>
/// Validates Authorization: Bearer tokens against hashed UserSessions in SQL Server.
/// </summary>
public class SessionAuthMiddleware
{
    private readonly RequestDelegate _next;

    public SessionAuthMiddleware(RequestDelegate next) => _next = next;

    public async Task InvokeAsync(HttpContext context, IUserSessionRepository sessionRepo, IUserRepository userRepo)
    {
        string? authHeader = context.Request.Headers.Authorization.FirstOrDefault();
        if (!string.IsNullOrWhiteSpace(authHeader) && authHeader.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
        {
            string rawToken = authHeader["Bearer ".Length..].Trim();
            if (!string.IsNullOrEmpty(rawToken))
            {
                byte[] tokenHash = CryptoHelper.ComputeSha256(rawToken);
                var session = sessionRepo.GetByTokenHash(tokenHash);
                if (session != null && session.IsActive())
                {
                    var user = userRepo.GetById(session.UserId);
                    if (user != null && user.Status == AccountStatus.Active && !user.IsExpired())
                    {
                        if (user.MustChangePassword && user.TempPasswordExpiresAt.HasValue && user.TempPasswordExpiresAt.Value <= DateTime.UtcNow)
                        {
                            sessionRepo.RevokeSession(session.SessionId);
                            context.Response.StatusCode = StatusCodes.Status401Unauthorized;
                            context.Response.ContentType = "application/json";
                            var expPayload = new ApiErrorResponse(
                                StatusCodes.Status401Unauthorized,
                                "TEMP_PASSWORD_EXPIRED",
                                "Your temporary password has expired and this session has been revoked.");
                            await context.Response.WriteAsync(JsonSerializer.Serialize(expPayload,
                                new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase }));
                            return;
                        }

                        context.Items[HttpContextAuthExtensions.UserItemKey] = user;
                        context.Items[HttpContextAuthExtensions.SessionItemKey] = session;
                        sessionRepo.TouchLastActivity(session.SessionId);

                        string reqPath = context.Request.Path.Value ?? string.Empty;
                        if (user.MustChangePassword
                            && reqPath.StartsWith("/api/", StringComparison.OrdinalIgnoreCase)
                            && !reqPath.StartsWith("/api/auth/", StringComparison.OrdinalIgnoreCase)
                            && !reqPath.StartsWith("/api/health", StringComparison.OrdinalIgnoreCase))
                        {
                            context.Response.StatusCode = StatusCodes.Status403Forbidden;
                            context.Response.ContentType = "application/json";
                            var payload = new ApiErrorResponse(
                                StatusCodes.Status403Forbidden,
                                "MUST_CHANGE_PASSWORD",
                                "Temporary password must be changed before accessing system resources.");
                            await context.Response.WriteAsync(JsonSerializer.Serialize(payload,
                                new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase }));
                            return;
                        }
                    }
                }
            }
        }

        await _next(context);
    }
}
