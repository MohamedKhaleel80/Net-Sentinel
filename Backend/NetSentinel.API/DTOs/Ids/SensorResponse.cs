namespace NetSentinel.API.DTOs.Ids;

public class SensorResponse
{
    public string SensorId { get; set; } = string.Empty;

    public string Name { get; set; } = string.Empty;

    public string? HostName { get; set; }

    public string Engine { get; set; } = string.Empty;

    public string? EngineVersion { get; set; }

    public string? AgentVersion { get; set; }

    public string MonitoringMode { get; set; } = string.Empty;

    public string Status { get; set; } = "Unknown";

    public string? AgentStatus { get; set; }

    public string? CaptureStatus { get; set; }

    public bool IsOnline { get; set; }

    public string StatusReason { get; set; } = string.Empty;

    public string? SelectedInterfaceId { get; set; }

    public string? SelectedInterfaceName { get; set; }

    public string? SelectedInterfaceDescription { get; set; }

    public string? CaptureInterface { get; set; }

    public string? DesiredInterfaceId { get; set; }

    public string? LastError { get; set; }

    public DateTimeOffset? LastErrorAtUtc { get; set; }

    public DateTimeOffset? LastHeartbeatAtUtc { get; set; }

    public DateTimeOffset? LastEventAtUtc { get; set; }

    public DateTimeOffset? LastCaptureEvidenceAtUtc { get; set; }

    public DateTimeOffset? CaptureStartedAtUtc { get; set; }

    public long PendingQueueCount { get; set; }

    public long QueueCapacity { get; set; }

    public long DeliveredEventCount { get; set; }

    public long AlertsReceivedCount { get; set; }

    public long EventsReceivedCount { get; set; }

    public long? PacketsCaptured { get; set; }

    public long? CaptureDrops { get; set; }

    public int? EventsPerMinute { get; set; }

    public string? RulesetVersion { get; set; }

    public List<IdsInterfaceDto> Interfaces { get; set; } = new();
}
