namespace NetSentinel.API.DTOs.Incidents;

public class IncidentCorrelationResponse
{
    public int IncidentId { get; set; }

    public long AlertId { get; set; }

    public string SourceIp { get; set; } = string.Empty;

    public string IncidentStatus { get; set; } = string.Empty;

    public int RiskScore { get; set; }

    public string RiskLevel { get; set; } = string.Empty;

    public List<string> RiskFactors { get; set; } = new();

    public List<CorrelatedAlertResponse> RelatedAlerts { get; set; } = new();

    public List<CorrelatedDeviceResponse> RelatedDevices { get; set; } = new();

    public List<CorrelatedBlockedIpResponse> BlockedIps { get; set; } = new();

    public List<string> Evidence { get; set; } = new();

    public DateTimeOffset GeneratedAtUtc { get; set; }
}

public class CorrelatedAlertResponse
{
    public long Id { get; set; }

    public DateTimeOffset OccurredAt { get; set; }

    public string SourceIp { get; set; } = string.Empty;

    public string DestinationIp { get; set; } = string.Empty;

    public string SnortRule { get; set; } = string.Empty;

    public string? Message { get; set; }

    public string Severity { get; set; } = string.Empty;

    public string Status { get; set; } = string.Empty;

    public int RiskScore { get; set; }

    public string RiskLevel { get; set; } = string.Empty;

    public List<string> RelationshipReasons { get; set; } = new();
}

public class CorrelatedDeviceResponse
{
    public int Id { get; set; }

    public string Name { get; set; } = string.Empty;

    public string IpAddress { get; set; } = string.Empty;

    public string? MacAddress { get; set; }

    public string? Hostname { get; set; }

    public string Status { get; set; } = string.Empty;

    public DateTimeOffset? LastSeen { get; set; }

    public string MatchReason { get; set; } = string.Empty;
}

public class CorrelatedBlockedIpResponse
{
    public int Id { get; set; }

    public string IpAddress { get; set; } = string.Empty;

    public string Status { get; set; } = string.Empty;

    public string? Reason { get; set; }

    public DateTimeOffset CreatedAt { get; set; }

    public DateTimeOffset? BlockedAt { get; set; }

    public DateTimeOffset? UnblockedAt { get; set; }
}
