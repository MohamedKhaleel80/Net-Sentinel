namespace NetSentinel.API.DTOs.Alerts;

public class AlertResponse
{
    public long Id { get; set; }

    public DateTimeOffset OccurredAt { get; set; }

    public long PacketNumber { get; set; }

    public string Protocol { get; set; } = string.Empty;

    public string SourceIp { get; set; } = string.Empty;

    public int? SourcePort { get; set; }

    public string DestinationIp { get; set; } = string.Empty;

    public int? DestinationPort { get; set; }

    public string SnortRule { get; set; } = string.Empty;

    public string Action { get; set; } = string.Empty;

    public string? Message { get; set; }

    public string Severity { get; set; } = string.Empty;

    public string Status { get; set; } = string.Empty;

    public DateTimeOffset CreatedAt { get; set; }

    // =====================================================
    // IDS identity (nullable for historical Snort alerts)
    // =====================================================

    public string? SensorId { get; set; }

    public string? SensorName { get; set; }

    public string Engine { get; set; } = "snort";

    public string? EngineVersion { get; set; }

    public string? RuleId { get; set; }

    public string? Category { get; set; }

    public string? CommunityId { get; set; }

    public string? FlowId { get; set; }

    public string? ApplicationProtocol { get; set; }

    public DateTimeOffset? IngestedAt { get; set; }

    /// <summary>
    /// True while the alert is unacknowledged. SignalR NewAlert delivery is
    /// the real-time path; this flag distinguishes new alerts from resolved
    /// historical records.
    /// </summary>
    public bool IsNew { get; set; }

    /// <summary>
    /// Deterministic 0-100 risk score derived from stored alert evidence. This
    /// is not a probability of compromise and does not trigger automatic blocks.
    /// </summary>
    public int RiskScore { get; set; }

    public string RiskLevel { get; set; } = string.Empty;

    public List<string> RiskFactors { get; set; } = new();
}