namespace NetSentinel.Ntopng.Models.Traffic;

public sealed class TrafficFlowDto
{
    /// <summary>ntopng flow key/hash when the upstream version exposes one.</summary>
    public string? FlowKey { get; init; }
    public string? SourceIp { get; init; }
    public string? SourceName { get; init; }
    public string? DestinationIp { get; init; }
    public string? DestinationName { get; init; }
    public int? SourcePort { get; init; }
    public int? DestinationPort { get; init; }
    public string? TransportProtocol { get; init; }
    public string? ApplicationProtocol { get; init; }
    public string? Status { get; init; }
    public long? ReceivedBytes { get; init; }
    public long? TransmittedBytes { get; init; }
    /// <summary>Total bytes ntopng reports for this flow (bytes/bytes.total).</summary>
    public long? TotalBytes { get; init; }
    /// <summary>Current flow throughput in bits/s (ntopng thpt.bps).</summary>
    public double? ThroughputBitsPerSecond { get; init; }
    /// <summary>Current flow packet rate in packets/s (ntopng thpt.pps).</summary>
    public double? ThroughputPacketsPerSecond { get; init; }
    /// <summary>Flow duration in seconds when reported by ntopng.</summary>
    public int? DurationSeconds { get; init; }
    public DateTimeOffset? StartTimeUtc { get; init; }
    public DateTimeOffset? LastSeenUtc { get; init; }
}
