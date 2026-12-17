using Fortress.Modules.Module01_UserRoleManagement;
using Fortress.Shared.Constants;
using Fortress.Shared.Contracts;
using Fortress.Shared.Enums;
using Fortress.Shared.Exceptions;
using Fortress.Shared.Utilities;

namespace Fortress.Modules.Module02_Authentication;

/// <summary>
/// Basic OOP model describing a login request outcome before 2FA OTP completion.
/// </summary>
public class LoginWorkflowResult
{
    public int UserId { get; set; }
    public string Email { get; set; } = string.Empty;
    public int RoleId { get; set; }
    public string RoleName { get; set; } = string.Empty;
    public string DashboardRoute { get; set; } = string.Empty;
    public bool RequiresOtp { get; set; } = true;
}

/// <summary>
/// Module 02: Basic OOP workflow helper for Authentication (Registration, Login Checks,
/// Cooldown Calculation, and Role Dashboard Routing from PDF workflow).
/// </summary>
public class AuthenticationWorkflow
{
    public static void ValidateRegistrationInputs(string fullName, string email, string password)
    {
        if (string.IsNullOrWhiteSpace(fullName))
            throw new ArgumentException("Full name is required.", nameof(fullName));

        if (string.IsNullOrWhiteSpace(email) || !email.Contains('@') || !email.Contains('.'))
            throw new ArgumentException("A valid email address is required.", nameof(email));

        if (string.IsNullOrWhiteSpace(password) || password.Length < SecurityDefaults.MinimumPasswordLength)
            throw new ArgumentException($"Password must be at least {SecurityDefaults.MinimumPasswordLength} characters long.", nameof(password));
    }

    public static void EnsureAccountCanSignIn(User user)
    {
        if (user == null)
            throw new FortressException("Invalid email or password.");

        if (user.IsLocked())
            throw new AccountLockedException(
                $"Account is locked due to high threat score ({user.ThreatScore}/100). Contact Administrator.",
                user.UserId,
                user.ThreatScore);

        if (user.IsInCooldown())
            throw new AccountLockedException(
                $"Too many failed password attempts. Try again after {user.LockoutExpiresAt:HH:mm:ss} UTC.",
                user.UserId,
                user.ThreatScore,
                user.LockoutExpiresAt);

        if (user.Status == AccountStatus.PendingVerification)
            throw new FortressException("Account pending email verification. Please verify your registration OTP first.");

        if (user.Status is AccountStatus.Frozen or AccountStatus.Disabled)
            throw new AccessDeniedException($"Account is {user.Status}. Access denied.");

        if (user.IsExpired())
            throw new FortressException("Temporary guest account has expired.");
    }

    public static bool VerifyPassword(string plainPassword, byte[] storedHash, byte[] storedSalt)
    {
        return CryptoHelper.VerifyPassword(plainPassword, storedHash, storedSalt);
    }

    /// <summary>
    /// Maps RoleId (1..6) to its dedicated dashboard path matching PDF Step 3 ("Open role specific dashboard").
    /// </summary>
    public static string GetDashboardRouteForRole(int roleId)
    {
        switch ((UserRole)roleId)
        {
            case UserRole.SuperUser:
                return "pages/dashboards/superuser-dashboard.html";
            case UserRole.SecurityAdmin:
                return "pages/dashboards/security-admin-dashboard.html";
            case UserRole.VaultManager:
                return "pages/dashboards/vault-manager-dashboard.html";
            case UserRole.Member:
                return "pages/dashboards/member-dashboard.html";
            case UserRole.Guest:
                return "pages/dashboards/guest-dashboard.html";
            case UserRole.Auditor:
                return "pages/dashboards/auditor-dashboard.html";
            default:
                return "pages/dashboards/member-dashboard.html";
        }
    }

    public static LoginWorkflowResult BuildLoginResult(IUserPrincipal user)
    {
        return new LoginWorkflowResult
        {
            UserId = user.UserId,
            Email = user.Email,
            RoleId = user.RoleId,
            RoleName = RoleNames.FromRoleId(user.RoleId),
            DashboardRoute = GetDashboardRouteForRole(user.RoleId),
            RequiresOtp = true
        };
    }
}
