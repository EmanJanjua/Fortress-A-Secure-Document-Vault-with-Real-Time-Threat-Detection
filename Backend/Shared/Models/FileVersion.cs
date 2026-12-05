namespace Fortress.Shared.Models;

/// <summary>
/// Immutable document version record (dbo.FileVersions), shared across File Management (Module 07) and File Versioning (Module 08).
/// </summary>
public class FileVersion
{
    public int VersionId { get; set; }
    public int FileId { get; set; }
    public int VersionNumber { get; set; }
    public string StoredPath { get; set; } = string.Empty;
    public byte[] FileHash { get; set; } = Array.Empty<byte>();
    public long SizeBytes { get; set; }
    public int UploadedBy { get; set; }
    public DateTime UploadedAt { get; set; } = DateTime.UtcNow;
}
