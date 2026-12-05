using Fortress.Shared.Contracts;
using Fortress.Shared.Database;
using Fortress.Shared.Models;
using Fortress.Modules.Module01_UserRoleManagement;
using Fortress.Api.DTOs;
using Fortress.Api.Middleware;
using Fortress.Core.Interfaces;
using Microsoft.AspNetCore.Mvc;

namespace Fortress.Api.Controllers;

[ApiController]
[Route("api/[controller]")]
public class SessionsController : ControllerBase
{
    private readonly IUserSessionRepository _sessionRepository;

    public SessionsController(IUserSessionRepository sessionRepository) => _sessionRepository = sessionRepository;

    [HttpGet]
    public IActionResult GetMySessions()
    {
        var user = HttpContext.GetCurrentUser();
        if (user == null)
            return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        var sessions = _sessionRepository.GetByUserId(user.UserId).Select(s => new
        {
            s.SessionId,
            s.UserId,
            s.DeviceName,
            s.CreatedAt,
            s.ExpiresAt,
            s.LastActivityAt,
            s.TopSecretVaultId,
            s.TopSecretTokenExpiresAt,
            s.IsRevoked
        });

        return Ok(sessions);
    }

    [HttpDelete("{sessionId:guid}")]
    public IActionResult RevokeSession(Guid sessionId)
    {
        var user = HttpContext.GetCurrentUser();
        if (user == null)
            return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        var owned = _sessionRepository.GetByUserId(user.UserId).FirstOrDefault(s => s.SessionId == sessionId);
        if (owned == null && !user.IsSystemAccount)
            return StatusCode(StatusCodes.Status403Forbidden, new ApiErrorResponse(403, "ACCESS_DENIED", "Cannot revoke another user's session."));

        _sessionRepository.RevokeSession(sessionId);
        return Ok(new { revoked = true });
    }
}
