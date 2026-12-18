namespace NetSentinel.Ntopng.Models.Traffic;

public sealed class TrafficProtocolDto
{
    public string Name { get; init; } = string.Empty;
    /// <summary>Meaning depends on <see cref="Metric"/> ("count" = flows, "bytes" = bytes).</summary>
    public double? Volume { get; init; }
    public string? Metric { get; init; }
    public long? Packets { get; init; }
    /// <summary>Computed as Volume / sum(Volume) over returned rows; null if not computable.</summary>
    public double? Percentage { get; init; }
}
