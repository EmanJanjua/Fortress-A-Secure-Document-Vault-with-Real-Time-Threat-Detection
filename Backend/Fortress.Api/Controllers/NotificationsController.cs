using Fortress.Api.Middleware;
using Fortress.Core.Interfaces;
using Fortress.Modules.Module01_UserRoleManagement;
using Fortress.Shared.Constants;
using Fortress.Shared.Models;
using Microsoft.AspNetCore.Mvc;

namespace Fortress.Api.Controllers;

[ApiController]
[Route("api/[controller]")]
public class NotificationsController : ControllerBase
{
    private readonly INotificationRepository _notificationRepository;
    private readonly IUserRepository _userRepository;

    public NotificationsController(INotificationRepository notificationRepository, IUserRepository userRepository)
    {
        _notificationRepository = notificationRepository;
        _userRepository = userRepository;
    }

    [HttpGet]
    public IActionResult GetNotifications()
    {
        var user = HttpContext.GetCurrentUser();
        if (user == null) return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        // Check permission directly so regular users opening Notifications are not marked as ACCESS_DENIED
        var permissions = _userRepository.GetUserPermissions(user.UserId);
        bool canViewGlobal = user.IsSystemAccount
            || permissions.Contains(PermissionCodes.ThreatView, StringComparer.OrdinalIgnoreCase);

        var list = canViewGlobal
            ? _notificationRepository.GetAllRecent(100)
            : _notificationRepository.GetByUserId(user.UserId, 100);

        return Ok(list);
    }
}
