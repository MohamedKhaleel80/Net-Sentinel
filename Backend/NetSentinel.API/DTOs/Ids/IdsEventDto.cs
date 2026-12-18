namespace NetSentinel.API.DTOs.Ids;

/// <summary>
/// One normalized IDS event. Timestamp is a string so EVE's
/// "2026-11-24T12:00:00.123456+0000" form can be validated explicitly rather
/// than rejected by the JSON serializer before validation runs.
/// </summary>
public class IdsEventDto
{
    public string? EventId { get; set; }

    /// <summary>
    /// Optional client fingerprint. The backend always computes its own
    /// canonical fingerprint for idempotency and does not trust this value.
    /// </summary>
    public string? Fingerprint { get; set; }

    public string EventType { get; set; } = "alert";

    public string? Timestamp { get; set; }

    public string? FlowId { get; set; }

    public string? CommunityId { get; set; }

    public string? SourceIp { get; set; }

    public int? SourcePort { get; set; }

    public string? DestinationIp { get; set; }

    public int? DestinationPort { get; set; }

    public string? Protocol { get; set; }

    public string? ApplicationProtocol { get; set; }

    public string? InInterface { get; set; }

    public string? OutInterface { get; set; }

    public IdsAlertDetailDto? Alert { get; set; }

    /// <summary>
    /// Sanitized original event JSON. Payload bytes are never included.
    /// </summary>
    public string? RawEvent { get; set; }
}
