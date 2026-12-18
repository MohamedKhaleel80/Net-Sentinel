namespace NetSentinel.API.DTOs.Analysis;

public sealed class ArtifactResponse
{
    public Guid Id { get; set; }

    public string Kind { get; set; } = string.Empty;

    public string FileName { get; set; } = string.Empty;

    public long SizeBytes { get; set; }

    public string Sha256 { get; set; } = string.Empty;

    public DateTimeOffset CreatedAt { get; set; }

    public string? SensorId { get; set; }

    public string? InterfaceName { get; set; }

    public string? CaptureFilter { get; set; }

    public DateTimeOffset? CaptureStartedAtUtc { get; set; }

    public DateTimeOffset? CaptureCompletedAtUtc { get; set; }

    public Guid? CaptureJobId { get; set; }

    public Guid? LatestAnalysisJobId { get; set; }

    public string? AnalysisStatus { get; set; }

    public string? AnalysisError { get; set; }

    public int? AlertCount { get; set; }

    public int? HighCount { get; set; }

    public int? MediumCount { get; set; }

    public int? LowCount { get; set; }

    public DateTimeOffset? AnalyzedAtUtc { get; set; }
}

public sealed class CreateAnalysisJobRequest
{
    public Guid ArtifactId { get; set; }
}

public sealed class AnalysisJobResponse
{
    public Guid Id { get; set; }

    public Guid ArtifactId { get; set; }

    public string? FileName { get; set; }

    public long? FileSizeBytes { get; set; }

    public string? Sha256 { get; set; }

    public string Status { get; set; } = string.Empty;

    public string? ProgressMessage { get; set; }

    public string? Error { get; set; }

    public string? Engine { get; set; }

    public string? EngineVersion { get; set; }

    public bool CancelRequested { get; set; }

    /// <summary>Queued, Pending or Processing.</summary>
    public bool IsActive { get; set; }

    /// <summary>Active and not already awaiting Agent cancellation.</summary>
    public bool CanCancel { get; set; }

    public DateTimeOffset CreatedAt { get; set; }

    public DateTimeOffset? StartedAt { get; set; }

    public DateTimeOffset? CompletedAt { get; set; }

    public int? AlertCount { get; set; }

    public int? HighCount { get; set; }

    public int? MediumCount { get; set; }

    public int? LowCount { get; set; }

    /// <summary>
    /// Sanitized result contract. Populated on the detail endpoint only.
    /// </summary>
    public System.Text.Json.JsonElement? Result { get; set; }
}

public sealed class AgentAnalysisJobResponse
{
    public Guid Id { get; set; }

    public Guid ArtifactId { get; set; }

    public string FileName { get; set; } = string.Empty;

    public long SizeBytes { get; set; }

    public string Sha256 { get; set; } = string.Empty;

    public string? SensorId { get; set; }
}

public sealed class AgentAnalysisProgressRequest
{
    public string SensorId { get; set; } = string.Empty;

    public string? Message { get; set; }
}

public sealed class AgentAnalysisProgressResponse
{
    public bool CancelRequested { get; set; }
}

public sealed class AgentAnalysisCompleteRequest
{
    public string SensorId { get; set; } = string.Empty;

    public string? Engine { get; set; }

    public string? EngineVersion { get; set; }

    /// <summary>
    /// Structured result produced from EVE JSON and independent PCAP
    /// metadata. Raw packets and payload bytes are not accepted.
    /// </summary>
    public System.Text.Json.JsonElement Result { get; set; }
}

public sealed class AgentAnalysisFailRequest
{
    public string SensorId { get; set; } = string.Empty;

    public string? Error { get; set; }
}

/// <summary>
/// Sent by the Agent when it has stopped Suricata because the operator
/// requested cancellation. Completion already committed by another request
/// wins; this request then receives a conflict.
/// </summary>
public sealed class AgentAnalysisCancelRequest
{
    public string SensorId { get; set; } = string.Empty;

    public string? Reason { get; set; }
}

/// <summary>
/// Read-only Agent and engine availability for the Analyze workspace. Agent
/// connectivity and live-engine health are reported separately because
/// offline PCAP analysis does not require live capture or an Npcap adapter.
/// </summary>
public sealed class AnalysisAvailabilityResponse
{
    public bool AgentAvailable { get; set; }

    public string? SensorId { get; set; }

    public string? SensorName { get; set; }

    public string? AgentStatus { get; set; }

    public string? SensorStatus { get; set; }

    public string? HostName { get; set; }

    public string? AgentVersion { get; set; }

    public DateTimeOffset? LastHeartbeatAtUtc { get; set; }

    public double? HeartbeatAgeSeconds { get; set; }

    public bool? HeartbeatIsCurrent { get; set; }

    public string? Engine { get; set; }

    public string? EngineVersion { get; set; }

    /// <summary>
    /// True only when the Agent is current and has reported a Suricata version.
    /// This describes offline-analysis readiness, not live capture health.
    /// </summary>
    public bool EngineReady { get; set; }

    public string? EngineMessage { get; set; }

    public int QueuedJobCount { get; set; }

    public int PendingJobCount { get; set; }

    public int ProcessingJobCount { get; set; }

    public string Message { get; set; } = string.Empty;

    public DateTimeOffset CheckedAtUtc { get; set; } = DateTimeOffset.UtcNow;
}

public sealed class AnalysisCapabilitiesResponse
{
    public long MaxUploadBytes { get; set; }

    public long MaxUserStorageBytes { get; set; }

    public int RetentionDays { get; set; }

    public int MaxCaptureDurationSeconds { get; set; }

    public long MaxCaptureBytes { get; set; }

    public int MaxConcurrentCapturesPerSensor { get; set; }

    /// <summary>
    /// Maximum HTTP multipart body accepted by the artifact upload endpoint.
    /// This transport ceiling applies before the per-file and per-user limits.
    /// </summary>
    public long MaxTransportBytes { get; set; } =
        AnalysisTransportLimits.MaxMultipartBytes;

    public IReadOnlyList<string> SupportedFormats { get; set; } =
        new[] { "pcap", "pcapng" };
}

/// <summary>
/// Transport limits shared by the upload endpoint attributes and the
/// capabilities contract. Kept in the DTO layer so controllers and services
/// cannot drift apart.
/// </summary>
public static class AnalysisTransportLimits
{
    public const long MaxMultipartBytes = 320L * 1024 * 1024;
}
