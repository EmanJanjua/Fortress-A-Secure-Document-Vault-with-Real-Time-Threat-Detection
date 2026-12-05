using Fortress.Shared.Constants;
using Fortress.Shared.Contracts;
using Fortress.Shared.Models;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;

namespace Fortress.Shared.Api;

/// <summary>
/// Authorization filter that enforces an authenticated session principal BEFORE ASP.NET Core [ApiController]
/// model binding/validation runs, preventing unauthenticated POST/PUT payloads from returning 400 Bad Request.
/// </summary>
[AttributeUsage(AttributeTargets.Class | AttributeTargets.Method)]
public sealed class RequireAuthAttribute : Attribute, IAuthorizationFilter
{
    public void OnAuthorization(AuthorizationFilterContext context)
    {
        if (context.HttpContext.Items[SecurityDefaults.CurrentUserItemKey] is not IUserPrincipal)
        {
            context.Result = new UnauthorizedObjectResult(
                new ApiErrorResponse(401, "UNAUTHORIZED", "Authentication required."));
        }
    }
}
