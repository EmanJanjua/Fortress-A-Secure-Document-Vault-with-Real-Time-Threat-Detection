using Fortress.Shared.Contracts;
using Fortress.Shared.Database;
using Fortress.Shared.Models;
using Fortress.Modules.Module01_UserRoleManagement;
using Fortress.Shared.Enums;
using Fortress.Shared.Utilities;
using Fortress.Core.Interfaces;
using Fortress.Core.Models.Domain;
using System.Text;

namespace Fortress.Services.Audit;

/// <summary>
/// Tamper-Evident Cryptographic Hash Chain Audit Logger.
/// Mathematically links each entry to its predecessor using SHA-256 canonical hashing.
/// </summary>
public class AuditLogger : IAuditLogger, IAuditVerifier
{
    private readonly IAuditRepository _auditRepository;
    private readonly object _lock = new();

    private static readonly byte[] GenesisPrevHash = new byte[32]; // 32 zero bytes for root record

    public AuditLogger(IAuditRepository auditRepository)
    {
        _auditRepository = auditRepository ?? throw new ArgumentNullException(nameof(auditRepository));
    }

    public void Log(int? userId, string action, string? resource, AuditResult result, string? ipOrDevice = null, bool isOverride = false)
    {
        lock (_lock)
        {
            var latest = _auditRepository.GetLatestEntry();
            byte[] prevHash = latest != null ? latest.EntryHash : GenesisPrevHash;
            DateTime timestamp = DateTime.UtcNow;

            byte[] entryHash = ComputeEntryHash(timestamp, userId, action, resource, result, ipOrDevice, isOverride, prevHash);

            var entry = new AuditEntry
            {
                Timestamp = timestamp,
                UserId = userId,
                Action = action,
                Resource = resource,
                Result = result,
                IpOrDevice = ipOrDevice,
                IsOverride = isOverride,
                PrevHash = prevHash,
                EntryHash = entryHash
            };

            _auditRepository.InsertAuditLog(entry);
        }
    }

    public IReadOnlyList<AuditEntry> GetRecentLogs(int count = 100)
    {
        return _auditRepository.GetRecent(count);
    }

    /// <summary>
    /// Traverses the entire audit log in chronological order, recomputes all hashes,
    /// and detects any modification, deletion, or reordering of records.
    /// </summary>
    public (bool IsValid, long? TamperedLogId, string Message) VerifyChain()
    {
        var allEntries = _auditRepository.GetAllChronological();
        if (allEntries.Count == 0)
        {
            return (true, null, "Audit log is empty. Chain is intact.");
        }

        byte[] expectedPrevHash = GenesisPrevHash;

        for (int i = 0; i < allEntries.Count; i++)
        {
            var current = allEntries[i];

            // 1. Verify link to previous entry
            byte[] actualPrevHash = current.PrevHash ?? GenesisPrevHash;
            if (!CryptoHelper.ConstantTimeEquals(actualPrevHash, expectedPrevHash))
            {
                return (false, current.LogId,
                    $"Chain broken at LogId #{current.LogId}: PrevHash does not match previous entry's EntryHash. (Row deletion or insertion detected).");
            }

            // 2. Recompute current entry hash
            byte[] recalculatedHash = ComputeEntryHash(
                current.Timestamp,
                current.UserId,
                current.Action,
                current.Resource,
                current.Result,
                current.IpOrDevice,
                current.IsOverride,
                actualPrevHash
            );

            // 3. Compare with stored EntryHash
            if (!CryptoHelper.ConstantTimeEquals(recalculatedHash, current.EntryHash))
            {
                return (false, current.LogId,
                    $"Data tampering detected at LogId #{current.LogId}: Stored EntryHash does not match canonical recomputed hash. (Content modification detected).");
            }

            expectedPrevHash = current.EntryHash;
        }

        return (true, null, $"Chain intact. Verified all {allEntries.Count} cryptographic entries successfully.");
    }

    public static byte[] ComputeEntryHash(
        DateTime timestamp,
        int? userId,
        string action,
        string? resource,
        AuditResult result,
        string? ipOrDevice,
        bool isOverride,
        byte[] prevHash)
    {
        // Canonical string representation
        string canonical = string.Join("|",
            timestamp.ToString("o"),
            userId?.ToString() ?? "NULL",
            action ?? "",
            resource ?? "",
            result.ToString(),
            ipOrDevice ?? "",
            isOverride ? "1" : "0",
            Convert.ToHexString(prevHash));

        return CryptoHelper.ComputeSha256(canonical);
    }
}
