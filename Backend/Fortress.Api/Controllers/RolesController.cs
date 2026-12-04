using Fortress.Api.DTOs;
using Fortress.Api.Middleware;
using Fortress.Core.Exceptions;
using Fortress.Core.Interfaces;
using Microsoft.AspNetCore.Mvc;

namespace Fortress.Api.Controllers;

[ApiController]
[Route("api/[controller]")]
public class RolesController : ControllerBase
{
    private readonly IRoleRepository _roleRepository;
    private readonly IAccessGuard _accessGuard;

    public RolesController(IRoleRepository roleRepository, IAccessGuard accessGuard)
    {
        _roleRepository = roleRepository;
        _accessGuard = accessGuard;
    }

    [HttpGet("matrix")]
    public IActionResult GetRoleMatrix()
    {
        var actor = HttpContext.GetCurrentUser();
        if (actor == null) return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        if (!_accessGuard.Check(actor, "USER_MANAGE", "Roles:Matrix"))
            throw new AccessDeniedException("Super User permission required to inspect Role Matrix.", "USER_MANAGE", "Roles:Matrix");

        return Ok(new
        {
            roles = _roleRepository.GetAllRoles(),
            permissions = _roleRepository.GetAllPermissions(),
            rolePermissions = _roleRepository.GetRolePermissionsMap()
        });
    }
}
