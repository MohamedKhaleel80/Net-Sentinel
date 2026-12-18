namespace NetSentinel.API.Models.Entities;

/// <summary>
/// An authorized request for the Windows Agent to capture packets. The
/// backend never executes capture commands itself.
/// </summary>
public class CaptureJob
{
    public Guid Id { get; set; } = Guid.NewGuid();

    public string SensorId { get; set; } = string.Empty;

    public string InterfaceId { get; set; } = string.Empty;

    public string InterfaceName { get; set; } = string.Empty;

    public string? Filter { get; set; }

    public int MaxDurationSeconds { get; set; }

    public long MaxBytes { get; set; }

    /// <summary>Pending, Running, Completed, Failed or Cancelled.</summary>
    public string Status { get; set; } = CaptureJobStatus.Pending;

    public bool StopRequested { get; set; }

    public int? RequestedByUserId { get; set; }

    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;

    public DateTimeOffset? StartedAt { get; set; }

    public DateTimeOffset? CompletedAt { get; set; }

    public DateTimeOffset? LastProgressAt { get; set; }

    public long BytesWritten { get; set; }

    public string? Error { get; set; }

    public Guid? ArtifactId { get; set; }

    public CaptureArtifact? Artifact { get; set; }
}

public static class CaptureJobStatus
{
    public const string Pending = "Pending";
    public const string Running = "Running";
    public const string Completed = "Completed";
    public const string Failed = "Failed";
    public const string Cancelled = "Cancelled";
}
