using Fortress.Shared.Models;
using Fortress.Shared.Utilities;

namespace Fortress.Modules.Module08_FileVersioning;

/// <summary>
/// Basic OOP DTO representing a clean summary of one file revision.
/// </summary>
public class FileVersionSummary
{
    public int VersionId { get; set; }
    public int FileId { get; set; }
    public int VersionNumber { get; set; }
    public long SizeBytes { get; set; }
    public string FileHashHex { get; set; } = string.Empty;
    public int UploadedBy { get; set; }
    public DateTime UploadedAt { get; set; }
}

/// <summary>
/// Module 08 (Handwritten PDF Module 9): Basic OOP helper for immutable File Versioning.
/// Computes next version numbers, builds summaries, and validates file integrity checksums.
/// </summary>
public static class FileVersioningHelper
{
    public static int GetNextVersionNumber(IReadOnlyList<FileVersion> existingVersions)
    {
        if (existingVersions == null || existingVersions.Count == 0)
            return 1;

        int highest = 0;
        foreach (FileVersion ver in existingVersions)
        {
            if (ver.VersionNumber > highest)
                highest = ver.VersionNumber;
        }
        return highest + 1;
    }

    public static FileVersion? FindVersionByNumber(IReadOnlyList<FileVersion> existingVersions, int versionNumber)
    {
        if (existingVersions == null)
            return null;

        foreach (FileVersion ver in existingVersions)
        {
            if (ver.VersionNumber == versionNumber)
                return ver;
        }
        return null;
    }

    public static bool VerifyChecksumMatches(Stream fileStream, byte[] expectedHash)
    {
        byte[] actualHash = CryptoHelper.ComputeSha256(fileStream);
        return CryptoHelper.ConstantTimeEquals(actualHash, expectedHash);
    }

    public static List<FileVersionSummary> ToSummaries(IReadOnlyList<FileVersion> versions)
    {
        var list = new List<FileVersionSummary>();
        if (versions == null)
            return list;

        foreach (FileVersion ver in versions)
        {
            list.Add(new FileVersionSummary
            {
                VersionId = ver.VersionId,
                FileId = ver.FileId,
                VersionNumber = ver.VersionNumber,
                SizeBytes = ver.SizeBytes,
                FileHashHex = CryptoHelper.ToHexString(ver.FileHash),
                UploadedBy = ver.UploadedBy,
                UploadedAt = ver.UploadedAt
            });
        }
        return list;
    }
}
