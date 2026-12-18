using Fortress.Shared.Contracts;
using Fortress.Shared.Database;
using Fortress.Shared.Models;
using Fortress.Modules.Module01_UserRoleManagement;
using Fortress.Modules.Module14_AuditHashChain;
using Fortress.Shared.Enums;
using Fortress.Shared.Utilities;
using Fortress.Core.Interfaces;
using Fortress.Core.Models.Domain;
using Microsoft.Data.SqlClient;
using System.Data;
using System.Text;

namespace Fortress.Services.Audit;

/// <summary>
/// Tamper-Evident Cryptographic Hash Chain Audit Logger.
/// Mathematically links each entry to its predecessor using SHA-256 canonical hashing.
/// </summary>
public class AuditLogger : IAuditLogger, IAuditVerifier, ITransactionalAuditLogger
{
    private readonly IAuditRepository _auditRepository;

    // Static lock synchronizes all scoped AuditLogger instances & background workers inside the API process.
    private static readonly object ChainLock = new();

    private static readonly byte[] GenesisPrevHash = AuditHashChainCalculator.GenesisPrevHash;

    public AuditLogger(IAuditRepository auditRepository)
    {
        _auditRepository = auditRepository ?? throw new ArgumentNullException(nameof(auditRepository));
    }

    public void Log(int? userId, string action, string? resource, AuditResult result, string? ipOrDevice = null, bool isOverride = false)
    {
        // Normalize and bound fields to SQL column sizes BEFORE hashing so stored values match recalculated hashes.
        string safeAction = AuditHashChainCalculator.NormalizeField(action, AuditHashChainCalculator.MaxActionLength, "UNKNOWN_ACTION")!;
        string? safeResource = AuditHashChainCalculator.NormalizeField(resource, AuditHashChainCalculator.MaxResourceLength);
        string? safeIp = AuditHashChainCalculator.NormalizeField(ipOrDevice, AuditHashChainCalculator.MaxIpOrDeviceLength);

        lock (ChainLock)
        {
            if (_auditRepository is IAtomicAuditRepository atomicRepo)
            {
                atomicRepo.InsertChainedAuditLog(prevHash => BuildEntry(prevHash, userId, safeAction, safeResource, result, safeIp, isOverride));
                return;
            }

            var latest = _auditRepository.GetLatestEntry();
            byte[] prevHash = latest != null && latest.EntryHash.Length == 32 ? latest.EntryHash : GenesisPrevHash;
            AuditEntry entry = BuildEntry(prevHash, userId, safeAction, safeResource, result, safeIp, isOverride);
            _auditRepository.InsertAuditLog(entry);
        }
    }

    public void AppendEntriesOnTransaction(
        SqlConnection connection,
        SqlTransaction transaction,
        IReadOnlyList<(int? UserId, string Action, string? Resource, AuditResult Result, string? IpOrDevice, bool IsOverride)> entries)
    {
        if (connection == null) throw new ArgumentNullException(nameof(connection));
        if (transaction == null) throw new ArgumentNullException(nameof(transaction));
        if (entries == null || entries.Count == 0) return;

        lock (ChainLock)
        {
            byte[] prevHash = GenesisPrevHash;
            const string latestSql = "SELECT TOP 1 EntryHash FROM dbo.AuditLog WITH (UPDLOCK, HOLDLOCK) ORDER BY LogId DESC;";
            using (var latestCmd = new SqlCommand(latestSql, connection, transaction) { CommandTimeout = 60 })
            {
                object? latestObj = latestCmd.ExecuteScalar();
                if (latestObj is byte[] bytes && bytes.Length == 32)
                {
                    prevHash = bytes;
                }
            }

            const string insertSql = @"
                INSERT INTO dbo.AuditLog
                (
                    Timestamp, UserId, Action, Resource, Result, IpOrDevice, IsOverride, PrevHash, EntryHash
                )
                VALUES
                (
                    @Timestamp, @UserId, @Action, @Resource, @Result, @IpOrDevice, @IsOverride, @PrevHash, @EntryHash
                );";

            foreach (var item in entries)
            {
                string safeAction = AuditHashChainCalculator.NormalizeField(item.Action, AuditHashChainCalculator.MaxActionLength, "UNKNOWN_ACTION")!;
                string? safeResource = AuditHashChainCalculator.NormalizeField(item.Resource, AuditHashChainCalculator.MaxResourceLength);
                string? safeIp = AuditHashChainCalculator.NormalizeField(item.IpOrDevice, AuditHashChainCalculator.MaxIpOrDeviceLength);

                AuditEntry built = BuildEntry(prevHash, item.UserId, safeAction, safeResource, item.Result, safeIp, item.IsOverride);

                using var cmd = new SqlCommand(insertSql, connection, transaction) { CommandTimeout = 60 };
                cmd.Parameters.Add(new SqlParameter("@Timestamp", SqlDbType.DateTime2) { Value = built.Timestamp });
                cmd.Parameters.Add(new SqlParameter("@UserId", SqlDbType.Int) { Value = (object?)built.UserId ?? DBNull.Value });
                cmd.Parameters.Add(new SqlParameter("@Action", SqlDbType.NVarChar, 100) { Value = built.Action });
                cmd.Parameters.Add(new SqlParameter("@Resource", SqlDbType.NVarChar, 250) { Value = (object?)built.Resource ?? DBNull.Value });
                cmd.Parameters.Add(new SqlParameter("@Result", SqlDbType.NVarChar, 20) { Value = built.Result.ToString() });
                cmd.Parameters.Add(new SqlParameter("@IpOrDevice", SqlDbType.NVarChar, 150) { Value = (object?)built.IpOrDevice ?? DBNull.Value });
                cmd.Parameters.Add(new SqlParameter("@IsOverride", SqlDbType.Bit) { Value = built.IsOverride });
                cmd.Parameters.Add(new SqlParameter("@PrevHash", SqlDbType.VarBinary, 32) { Value = built.PrevHash! });
                cmd.Parameters.Add(new SqlParameter("@EntryHash", SqlDbType.VarBinary, 32) { Value = built.EntryHash });
                cmd.ExecuteNonQuery();

                prevHash = built.EntryHash;
            }
        }
    }

    private static AuditEntry BuildEntry(
        byte[] prevHash,
        int? userId,
        string safeAction,
        string? safeResource,
        AuditResult result,
        string? safeIp,
        bool isOverride)
    {
        DateTime timestamp = DateTime.UtcNow;
        byte[] entryHash = ComputeEntryHash(timestamp, userId, safeAction, safeResource, result, safeIp, isOverride, prevHash);

        return new AuditEntry
        {
            Timestamp = timestamp,
            UserId = userId,
            Action = safeAction,
            Resource = safeResource,
            Result = result,
            IpOrDevice = safeIp,
            IsOverride = isOverride,
            PrevHash = prevHash,
            EntryHash = entryHash
        };
    }

    public IReadOnlyList<AuditEntry> GetRecentLogs(int count = 100)
    {
        return _auditRepository.GetRecent(count);
    }

    public (bool IsValid, long? TamperedLogId, string Message) VerifyChain()
    {
        AuditChainVerificationReport report = VerifyChainDetailed();
        return (report.IsValid, report.TamperedLogId, report.Message);
    }

    /// <summary>
    /// Traverses the entire audit log in chronological order, recomputes all hashes,
    /// and detects any modification, deletion, reordering, or broken chain links.
    /// </summary>
    public AuditChainVerificationReport VerifyChainDetailed()
    {
        IReadOnlyList<AuditEntry> allEntries;
        try
        {
            allEntries = _auditRepository.GetAllChronological();
        }
        catch (Exception ex)
        {
            return new AuditChainVerificationReport
            {
                Status = "VerificationCouldNotBeCompleted",
                IsValid = false,
                TamperedLogId = null,
                TotalChecked = 0,
                BrokenCount = 0,
                BrokenLogIds = Array.Empty<long>(),
                Message = $"Verification could not be completed: {ex.Message}"
            };
        }

        if (allEntries.Count == 0)
        {
            return new AuditChainVerificationReport
            {
                Status = "ChainIntact",
                IsValid = true,
                TamperedLogId = null,
                TotalChecked = 0,
                BrokenCount = 0,
                BrokenLogIds = Array.Empty<long>(),
                Message = "Audit log is empty. Chain is intact."
            };
        }

        byte[] expectedPrevHash = GenesisPrevHash;
        long? firstBrokenId = null;
        string? firstReason = null;
        bool hasTamperEvidence = false;
        var brokenIds = new List<long>();

        for (int i = 0; i < allEntries.Count; i++)
        {
            AuditEntry current = allEntries[i];
            bool rowBroken = false;
            string? rowReason = null;

            // 1. Verify PrevHash links cleanly to the previous record (or GenesisPrevHash for the first row)
            bool prevMissingOrWrongSize = current.PrevHash == null
                ? (i > 0) // First row may store NULL or 32 zero bytes; subsequent rows must never be NULL
                : current.PrevHash.Length != 32;

            byte[] actualPrevHash = current.PrevHash ?? GenesisPrevHash;

            if (prevMissingOrWrongSize || !AuditHashChainCalculator.HashesMatch(actualPrevHash, expectedPrevHash))
            {
                rowBroken = true;
                hasTamperEvidence = true;
                rowReason = i == 0
                    ? $"Chain broken at LogId #{current.LogId}: Initial PrevHash does not match the genesis zero hash."
                    : $"Chain broken at LogId #{current.LogId}: PrevHash does not match previous entry's EntryHash (row deletion, insertion, or concurrency break detected).";
            }

            // 2. Verify EntryHash length and canonical SHA-256 recomputation
            if (current.EntryHash == null || current.EntryHash.Length != 32)
            {
                rowBroken = true;
                rowReason ??= $"Verification failed at LogId #{current.LogId}: Stored EntryHash is missing or malformed.";
            }
            else
            {
                byte[] recalculatedHash = ComputeEntryHash(
                    current.Timestamp,
                    current.UserId,
                    current.Action,
                    current.Resource,
                    current.Result,
                    current.IpOrDevice,
                    current.IsOverride,
                    actualPrevHash);

                if (!AuditHashChainCalculator.HashesMatch(recalculatedHash, current.EntryHash))
                {
                    rowBroken = true;
                    hasTamperEvidence = true;
                    rowReason ??= $"Data tampering detected at LogId #{current.LogId}: Stored EntryHash does not match canonical recomputed hash.";
                }
            }

            if (rowBroken)
            {
                brokenIds.Add(current.LogId);
                if (!firstBrokenId.HasValue)
                {
                    firstBrokenId = current.LogId;
                    firstReason = rowReason;
                }
            }

            expectedPrevHash = (current.EntryHash != null && current.EntryHash.Length == 32)
                ? current.EntryHash
                : GenesisPrevHash;
        }

        if (brokenIds.Count > 0)
        {
            string status = hasTamperEvidence ? "TamperingDetected" : "VerificationFailed";
            string suffix = brokenIds.Count > 1
                ? $" ({brokenIds.Count} broken entries across {allEntries.Count} checked records.)"
                : string.Empty;

            return new AuditChainVerificationReport
            {
                Status = status,
                IsValid = false,
                TamperedLogId = firstBrokenId,
                TotalChecked = allEntries.Count,
                BrokenCount = brokenIds.Count,
                BrokenLogIds = brokenIds.Take(25).ToList(),
                Message = (firstReason ?? $"Verification failed at LogId #{firstBrokenId}.") + suffix
            };
        }

        return new AuditChainVerificationReport
        {
            Status = "ChainIntact",
            IsValid = true,
            TamperedLogId = null,
            TotalChecked = allEntries.Count,
            BrokenCount = 0,
            BrokenLogIds = Array.Empty<long>(),
            Message = $"Chain intact. Verified all {allEntries.Count} cryptographic entries successfully."
        };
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
        return AuditHashChainCalculator.ComputeEntryHash(
            timestamp, userId, action, resource, result, ipOrDevice, isOverride, prevHash);
    }
}
