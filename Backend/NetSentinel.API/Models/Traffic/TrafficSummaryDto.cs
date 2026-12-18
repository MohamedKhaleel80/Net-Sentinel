namespace NetSentinel.Ntopng.Models.Traffic;

public sealed class TrafficSummaryDto
{
    public int InterfaceId { get; init; }
    public string? InterfaceName { get; init; }
    /// <summary>Only populated if ntopng reports a status field; otherwise null.</summary>
    public string? Status { get; init; }
    /// <summary>ntopng throughput.download.bps (bits/s). Assumed to be traffic toward the local network.</summary>
    public double? IncomingBitsPerSecond { get; init; }
    /// <summary>ntopng throughput.upload.bps (bits/s).</summary>
    public double? OutgoingBitsPerSecond { get; init; }
    public long? ReceivedBytes { get; init; }
    public long? TransmittedBytes { get; init; }
    public long? TotalBytes { get; init; }
    public long? ActiveHosts { get; init; }
    public long? ActiveFlows { get; init; }
    /// <summary>Time this module fetched the data (UTC), not an ntopng-side timestamp.</summary>
    public DateTimeOffset MeasuredAtUtc { get; init; }
}
