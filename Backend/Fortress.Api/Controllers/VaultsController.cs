using Fortress.Api.DTOs;
using Fortress.Api.Middleware;
using Fortress.Core.Enums;
using Fortress.Core.Interfaces;
using Fortress.Core.Models.Domain;
using Fortress.Services.Vaults;
using Microsoft.AspNetCore.Mvc;

namespace Fortress.Api.Controllers;

[ApiController]
[Route("api/[controller]")]
public class VaultsController : ControllerBase
{
    private readonly VaultService _vaultService;
    private readonly IVaultRepository _vaultRepository;

    public VaultsController(VaultService vaultService, IVaultRepository vaultRepository)
    {
        _vaultService = vaultService;
        _vaultRepository = vaultRepository;
    }

    [HttpGet]
    public IActionResult GetVaults()
    {
        var user = HttpContext.GetCurrentUser();
        if (user == null) return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        var vaults = _vaultService.GetAccessibleVaults(user).Select(v => MapVaultDto(v, user));
        return Ok(vaults);
    }

    [HttpGet("{vaultId:int}")]
    public IActionResult GetVaultById(int vaultId)
    {
        var user = HttpContext.GetCurrentUser();
        if (user == null) return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        var v = _vaultService.GetVaultById(user, vaultId);
        return Ok(MapVaultDto(v, user));
    }

    [HttpPost]
    public IActionResult CreateVault([FromBody] CreateVaultRequest req)
    {
        var user = HttpContext.GetCurrentUser();
        if (user == null) return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        if (!Enum.TryParse<VaultClassification>(req.Classification?.Replace(" ", ""), true, out var classification))
            throw new ArgumentException("Classification must be Normal, Confidential, or TopSecret.");

        var created = _vaultService.CreateVault(user, req.Name, req.Description ?? "", classification);
        return StatusCode(StatusCodes.Status201Created, MapVaultDto(created, user));
    }

    [HttpPut("{vaultId:int}")]
    public IActionResult UpdateVault(int vaultId, [FromBody] UpdateVaultRequest req)
    {
        var user = HttpContext.GetCurrentUser();
        if (user == null) return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        if (!Enum.TryParse<VaultClassification>(req.Classification?.Replace(" ", ""), true, out var classification))
            throw new ArgumentException("Classification must be Normal, Confidential, or TopSecret.");

        var updated = _vaultService.UpdateVault(user, vaultId, req.Name, req.Description ?? "", classification, req.IsActive);
        return Ok(MapVaultDto(updated, user));
    }

    [HttpGet("{vaultId:int}/access")]
    public IActionResult GetVaultAccess(int vaultId)
    {
        var user = HttpContext.GetCurrentUser();
        if (user == null) return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        return Ok(_vaultService.GetAccessList(user, vaultId));
    }

    [HttpPost("{vaultId:int}/access")]
    public IActionResult GrantVaultAccess(int vaultId, [FromBody] GrantVaultAccessRequest req)
    {
        var user = HttpContext.GetCurrentUser();
        if (user == null) return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        _vaultService.GrantAccess(user, vaultId, req.UserId, req.CanView, req.CanDownload, req.CanUpload, req.CanShare, req.ExpiresAt);
        return Ok(new { granted = true, vaultId, userId = req.UserId });
    }

    [HttpDelete("{vaultId:int}/access/{targetUserId:int}")]
    public IActionResult RevokeVaultAccess(int vaultId, int targetUserId)
    {
        var user = HttpContext.GetCurrentUser();
        if (user == null) return Unauthorized(new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));

        _vaultService.RevokeAccess(user, vaultId, targetUserId);
        return Ok(new { revoked = true, vaultId, userId = targetUserId });
    }

    private object MapVaultDto(Vault v, Fortress.Core.Models.Domain.Users.User user)
    {
        bool full = user.IsSystemAccount || v.OwnerId == user.UserId;
        var access = full ? null : _vaultRepository.GetAccess(v.VaultId, user.UserId);
        return new
        {
            v.VaultId,
            v.Name,
            v.Description,
            classification = v.Classification.ToString(), // Canonical "TopSecret"
            v.OwnerId,
            v.IsActive,
            v.CreatedAt,
            v.UpdatedAt,
            myAccess = new
            {
                canView = full || (access?.CanView ?? false),
                canDownload = full || (access?.CanDownload ?? false),
                canUpload = full || (access?.CanUpload ?? false),
                canShare = full || (access?.CanShare ?? false)
            }
        };
    }
}
