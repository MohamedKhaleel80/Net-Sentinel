using System.Text.Json;

namespace NetSentinel.WindowsAgent.Delivery;

public sealed class AgentEventBatch
{
    public string SensorId { get; set; } = string.Empty;

    public string? AgentVersion { get; set; }

    public string? Engine { get; set; }

    public string? EngineVersion { get; set; }

    public List<Events.AgentEvent> Events { get; set; } = new();
}

public sealed class AgentRejectedEvent
{
    public int Index { get; set; }

    public string? EventId { get; set; }

    public string? Fingerprint { get; set; }

    public string Reason { get; set; } = string.Empty;

    public bool Permanent { get; set; } = true;
}

public sealed class AgentIngestionResponse
{
    public int Accepted { get; set; }

    public int AlertsStored { get; set; }

    public int Duplicates { get; set; }

    public int Ignored { get; set; }

    public List<AgentRejectedEvent> Rejected { get; set; } = new();

    public DateTimeOffset ReceivedAtUtc { get; set; }
}

public sealed class AgentHeartbeatResponse
{
    public DateTimeOffset ServerTimeUtc { get; set; }

    public bool RemoteControlEnabled { get; set; }

    public string? DesiredInterfaceId { get; set; }

    public string Message { get; set; } = string.Empty;
}

public sealed class AgentClaimRequest
{
    public string SensorId { get; set; } = string.Empty;
}

public sealed class AgentCaptureJob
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

public sealed class AgentCaptureProgressRequest
{
    public string SensorId { get; set; } = string.Empty;

    public string Status { get; set; } = "Running";

    public long BytesWritten { get; set; }

    public string? Error { get; set; }
}

public sealed class AgentCaptureProgressResponse
{
    public bool StopRequested { get; set; }
}

public sealed class AgentCaptureFailRequest
{
    public string SensorId { get; set; } = string.Empty;

    public string? Error { get; set; }
}

public sealed class AgentAnalysisJob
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

    public object? Result { get; set; }
}

public sealed class AgentAnalysisFailRequest
{
    public string SensorId { get; set; } = string.Empty;

    public string? Error { get; set; }
}

public sealed class AgentAnalysisCancelRequest
{
    public string SensorId { get; set; } = string.Empty;

    public string? Reason { get; set; }
}

public enum BackendCallKind
{
    Success,
    AuthenticationFailure,
    PermanentFailure,
    RetryableFailure,
    Unreachable
}

public sealed record BackendCallResult<T>(
    BackendCallKind Kind,
    int? StatusCode,
    T? Response,
    string Message)
{
    public bool IsSuccess => Kind == BackendCallKind.Success;
}
