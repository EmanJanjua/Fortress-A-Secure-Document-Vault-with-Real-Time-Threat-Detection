using Fortress.Shared.Contracts;
using Fortress.Shared.Database;
using Fortress.Shared.Models;
using Fortress.Modules.Module01_UserRoleManagement;
using Fortress.Api.DTOs;
using Fortress.Api.Middleware;
using Fortress.Services.Dashboards;
using Microsoft.AspNetCore.Mvc;

namespace Fortress.Api.Controllers;

[ApiController]
[Route("api/[controller]")]
public class DashboardsController : ControllerBase
{
    private readonly DashboardService _dashboardService;

    public DashboardsController(DashboardService dashboardService) => _dashboardService = dashboardService;

    [HttpGet("overview")]
    public IActionResult GetOverview()
    {
        var user = HttpContext.GetCurrentUser();
        if (user == null)
            return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        return Ok(_dashboardService.GetOverviewForUser(user));
    }
}
