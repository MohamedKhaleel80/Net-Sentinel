namespace NetSentinel.API.Models.Entities;

/// <summary>
/// A stored PCAP/PCAPNG file. Artifacts are intentionally separate from the
/// live alert pipeline: offline analysis never writes into Alerts, Sensors,
/// topology, or SignalR live events.
/// </summary>
public class CaptureArtifact
{
    public Guid Id { get; set; } = Guid.NewGuid();

    /// <summary>Capture or Upload.</summary>
    public string Kind { get; set; } = "Upload";

    public string OriginalFileName { get; set; } = string.Empty;

    /// <summary>
    /// Generated filename only. User-supplied names are never used as paths.
    /// </summary>
    public string StoredFileName { get; set; } = string.Empty;

    /// <summary>Path relative to the configured artifact root.</summary>
    public string RelativePath { get; set; } = string.Empty;

    public string Sha256 { get; set; } = string.Empty;

    public long SizeBytes { get; set; }

    public int? OwnerUserId { get; set; }

    public string? SensorId { get; set; }

    public string? InterfaceId { get; set; }

    public string? InterfaceName { get; set; }

    public string? CaptureFilter { get; set; }

    public DateTimeOffset? CaptureStartedAtUtc { get; set; }

    public DateTimeOffset? CaptureCompletedAtUtc { get; set; }

    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;

    public ICollection<AnalysisJob> AnalysisJobs { get; set; } =
        new List<AnalysisJob>();

    public CaptureJob? CaptureJob { get; set; }
}
