namespace NetSentinel.API.Models.Entities;

/// <summary>
/// A registered IDS sensor as reported by a NetSentinel Windows Agent.
/// Sensor state is always the last state explicitly reported by the Agent;
/// the backend never infers that an engine is running from the existence of
/// this record.
/// </summary>
public class Sensor
{
    public int Id { get; set; }

    /// <summary>
    /// Stable identifier chosen by the Agent (for example the Windows
    /// hostname plus a short installation identifier).
    /// </summary>
    public string SensorId { get; set; } = string.Empty;

    public string Name { get; set; } = string.Empty;

    public string? HostName { get; set; }

    public string Engine { get; set; } = "suricata";

    public string? EngineVersion { get; set; }

    public string? AgentVersion { get; set; }

    /// <summary>
    /// HostMonitoring or NetworkWide. This describes the validated visibility
    /// scope of the capture source, not a marketing claim.
    /// </summary>
    public string MonitoringMode { get; set; } = "HostMonitoring";

    public string Status { get; set; } = "Unknown";

    public string? AgentStatus { get; set; }

    public string? CaptureStatus { get; set; }

    public string? SelectedInterfaceId { get; set; }

    public string? SelectedInterfaceName { get; set; }

    public string? SelectedInterfaceDescription { get; set; }

    public string? CaptureInterface { get; set; }

    /// <summary>
    /// Interface requested by an authorized operator. The Agent validates the
    /// value against its own enumerated interfaces before applying it.
    /// </summary>
    public string? DesiredInterfaceId { get; set; }

    public DateTimeOffset? DesiredInterfaceSetAtUtc { get; set; }

    public int? DesiredInterfaceSetByUserId { get; set; }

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

    /// <summary>
    /// JSON array of interfaces last reported by the Agent. Used to populate
    /// the operator interface picker without accepting arbitrary strings.
    /// </summary>
    public string? InterfacesJson { get; set; }

    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;

    public DateTimeOffset? UpdatedAt { get; set; }

    public ICollection<Alert> Alerts { get; set; } = new List<Alert>();
}
