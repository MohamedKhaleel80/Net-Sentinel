namespace NetSentinel.Ntopng.Models.Traffic;

public sealed class PagedResult<T>
{
    public IReadOnlyList<T> Items { get; init; } = Array.Empty<T>();
    public int Page { get; init; }
    public int PageSize { get; init; }
    /// <summary>Null when ntopng did not report a total.</summary>
    public long? TotalCount { get; init; }
    public bool HasMore { get; init; }
}
