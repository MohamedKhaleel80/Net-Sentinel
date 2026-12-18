namespace NetSentinel.Ntopng.Models.Traffic;

public sealed class NtopngHealthDto
{
    public bool Reachable { get; init; }
    public bool Authenticated { get; init; }
    public string Status { get; init; } = "unknown";
    public int? InterfaceId { get; init; }
    public string? InterfaceName { get; init; }
    public string? Message { get; init; }
    public DateTimeOffset CheckedAtUtc { get; init; }
}
