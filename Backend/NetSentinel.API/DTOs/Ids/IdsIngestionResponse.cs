namespace NetSentinel.API.DTOs.Ids;

public class IdsRejectedEvent
{
    public int Index { get; set; }

    public string? EventId { get; set; }

    public string? Fingerprint { get; set; }

    public string Reason { get; set; } = string.Empty;

    /// <summary>
    /// True when retrying the same event cannot succeed without a change.
    /// The Agent dead-letters these instead of retrying forever.
    /// </summary>
    public bool Permanent { get; set; } = true;
}

public class IdsIngestionResponse
{
    /// <summary>
    /// Events newly persisted as alerts plus non-alert events accepted for
    /// sensor health accounting.
    /// </summary>
    public int Accepted { get; set; }

    public int AlertsStored { get; set; }

    public int Duplicates { get; set; }

    public int Ignored { get; set; }

    public List<IdsRejectedEvent> Rejected { get; set; } = new();

    public DateTimeOffset ReceivedAtUtc { get; set; }
}
