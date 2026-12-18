using NetSentinel.API.DTOs.Ids;

namespace NetSentinel.API.DTOs.Capture;

public sealed class CaptureInterfaceResponse
{
    public bool AgentAvailable { get; set; }

    public string? SensorId { get; set; }

    public string? SensorName { get; set; }

    public string? AgentStatus { get; set; }

    public string? SensorStatus { get; set; }

    public string Message { get; set; } = string.Empty;

    public DateTimeOffset CheckedAtUtc { get; set; } = DateTimeOffset.UtcNow;

    // Additive, real Agent-reported metadata. Nullable values remain null when
    // the Agent has never reported them; the backend never infers a healthy
    // engine or a current host heartbeat.
    public DateTimeOffset? LastHeartbeatAtUtc { get; set; }

    public double? HeartbeatAgeSeconds { get; set; }

    public bool? HeartbeatIsCurrent { get; set; }

    public string? HostName { get; set; }

    public string? AgentVersion { get; set; }

    public string? Engine { get; set; }

    public string? EngineVersion { get; set; }

    public string? CaptureStatus { get; set; }

    public string? MonitoringMode { get; set; }

    public string? LastError { get; set; }

    public DateTimeOffset? LastErrorAtUtc { get; set; }

    public int CaptureCapableInterfaceCount { get; set; }

    public List<IdsInterfaceDto> Interfaces { get; set; } = new();
}

public sealed class CreateCaptureJobRequest
{
    public string InterfaceId { get; set; } = string.Empty;

    public int DurationSeconds { get; set; } = 60;

    public long MaxBytes { get; set; } = 25L * 1024 * 1024;

    public string? Filter { get; set; }
}

public sealed class CaptureJobResponse
{
    public Guid Id { get; set; }

    public string SensorId { get; set; } = string.Empty;

    public string InterfaceId { get; set; } = string.Empty;

    public string InterfaceName { get; set; } = string.Empty;

    public string? Filter { get; set; }

    public int MaxDurationSeconds { get; set; }

    public long MaxBytes { get; set; }

    public string Status { get; set; } = string.Empty;

    public bool StopRequested { get; set; }

    public DateTimeOffset CreatedAt { get; set; }

    public DateTimeOffset? StartedAt { get; set; }

    public DateTimeOffset? CompletedAt { get; set; }

    public DateTimeOffset? LastProgressAt { get; set; }

    public long BytesWritten { get; set; }

    public string? Error { get; set; }

    public Guid? ArtifactId { get; set; }
}

public sealed class AgentCaptureJobResponse
{
    public Guid Id { get; set; }

    public string SensorId { get; set; } = string.Empty;

    public string InterfaceId { get; set; } = string.Empty;

    public string InterfaceName { get; set; } = string.Empty;

    public string? Filter { get; set; }

    public int MaxDurationSeconds { get; set; }

    public long MaxBytes { get; set; }

    public bool StopRequested { get; set; }
}

public sealed class AgentClaimRequest
{
    public string SensorId { get; set; } = string.Empty;
}

public sealed class AgentCaptureProgressRequest
{
    public string SensorId { get; set; } = string.Empty;

    /// <summary>Running or Failed.</summary>
    public string Status { get; set; } = "Running";

    public long BytesWritten { get; set; }

    public string? Error { get; set; }
}

public sealed class AgentCaptureFailRequest
{
    public string SensorId { get; set; } = string.Empty;

    public string? Error { get; set; }
}

public sealed class AgentCaptureProgressResponse
{
    public bool StopRequested { get; set; }
}
