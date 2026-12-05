namespace Fortress.Shared.Contracts;

/// <summary>
/// Cross-module contract allowing AccessGuard (Module 05) to validate ShareLink expiry and view caps.
/// </summary>
public interface IShareLinkCheck
{
    int LinkId { get; }
    bool IsValid();
}
