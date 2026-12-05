using Fortress.Shared.Contracts;
using Fortress.Shared.Database;
using Fortress.Shared.Models;
using Fortress.Modules.Module01_UserRoleManagement;

namespace Fortress.Services.Authentication;

/// <summary>
/// Singleton Pattern Implementation.
/// Manages the current authenticated user session in memory for the desktop client.
/// Thread-safe singleton using lazy initialization.
/// </summary>
public sealed class SessionManager
{
    private static readonly Lazy<SessionManager> _instance = new(() => new SessionManager());

    public static SessionManager Instance => _instance.Value;

    private readonly object _lock = new();

    public User? CurrentUser { get; private set; }
    public Guid SessionId { get; private set; }
    public DateTime? LoginTime { get; private set; }
    public bool IsAuthenticated => CurrentUser != null;

    private SessionManager() { }

    public void SetSession(User user, Guid sessionId)
    {
        lock (_lock)
        {
            CurrentUser = user ?? throw new ArgumentNullException(nameof(user));
            SessionId = sessionId;
            LoginTime = DateTime.UtcNow;
        }
    }

    public void TerminateSession()
    {
        lock (_lock)
        {
            CurrentUser = null;
            SessionId = Guid.Empty;
            LoginTime = null;
        }
    }
}
