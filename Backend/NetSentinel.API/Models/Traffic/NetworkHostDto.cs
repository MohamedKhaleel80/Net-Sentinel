namespace NetSentinel.Ntopng.Models.Traffic;

public sealed class NetworkHostDto
{
    public string? IpAddress { get; init; }
    public string? MacAddress { get; init; }
    public string? Hostname { get; init; }
    public long? ReceivedBytes { get; init; }
    public long? TransmittedBytes { get; init; }
    public long? TotalBytes { get; init; }
    /// <summary>Current host throughput in bits/s (ntopng thpt.bps).</summary>
    public double? ThroughputBitsPerSecond { get; init; }
    /// <summary>Current host packet rate in packets/s (ntopng thpt.pps).</summary>
    public double? ThroughputPacketsPerSecond { get; init; }
    /// <summary>Number of active flows currently tracked for this host.</summary>
    public int? ActiveFlowCount { get; init; }
    public DateTimeOffset? LastSeenUtc { get; init; }
}
