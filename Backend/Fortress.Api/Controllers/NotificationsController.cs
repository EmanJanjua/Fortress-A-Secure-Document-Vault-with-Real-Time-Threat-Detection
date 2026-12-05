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
public class NotificationsController : ControllerBase
{
    private readonly INotificationRepository _notificationRepository;
    private readonly IAccessGuard _accessGuard;

    public NotificationsController(INotificationRepository notificationRepository, IAccessGuard accessGuard)
    {
        _notificationRepository = notificationRepository;
        _accessGuard = accessGuard;
    }

    [HttpGet]
    public IActionResult GetNotifications()
    {
        var user = HttpContext.GetCurrentUser();
        if (user == null) return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        bool canViewGlobal = user.IsSystemAccount || _accessGuard.Check(user, "THREAT_VIEW", "Notifications:Global");
        var list = canViewGlobal
            ? _notificationRepository.GetAllRecent(100)
            : _notificationRepository.GetByUserId(user.UserId, 100);

        return Ok(list);
    }
}
