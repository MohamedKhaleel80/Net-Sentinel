namespace NetSentinel.API.Models.Entities;

/// <summary>
/// Offline Suricata analysis of one stored artifact. Analysis jobs and results
/// are deliberately independent from live sensors and live alerts.
/// </summary>
public class AnalysisJob
{
    public Guid Id { get; set; } = Guid.NewGuid();

    public Guid ArtifactId { get; set; }

    public CaptureArtifact? Artifact { get; set; }

    /// <summary>
    /// Agent that claimed the job. Null while no compatible Agent has polled.
    /// </summary>
    public string? SensorId { get; set; }

    /// <summary>Queued, Pending, Processing, Completed, Failed or Cancelled.</summary>
    public string Status { get; set; } = AnalysisJobStatus.Queued;

    public string? ProgressMessage { get; set; }

    public string? Engine { get; set; }

    public string? EngineVersion { get; set; }

    public string? Error { get; set; }

    public bool CancelRequested { get; set; }

    public int? RequestedByUserId { get; set; }

    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;

    public DateTimeOffset? StartedAt { get; set; }

    public DateTimeOffset? CompletedAt { get; set; }

    public AnalysisResult? Result { get; set; }
}

public static class AnalysisJobStatus
{
    public const string Queued = "Queued";
    public const string Pending = "Pending";
    public const string Processing = "Processing";
    public const string Completed = "Completed";
    public const string Failed = "Failed";
    public const string Cancelled = "Cancelled";
}
