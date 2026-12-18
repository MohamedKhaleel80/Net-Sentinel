namespace NetSentinel.API.DTOs.Common;

/// <summary>
/// Backward-compatible paged envelope used by the history endpoints. Existing
/// non-paged endpoints keep returning plain arrays so older clients are not
/// broken.
/// </summary>
public sealed class PagedResponse<T>
{
    public IReadOnlyList<T> Items { get; set; } = Array.Empty<T>();

    public int Page { get; set; }

    public int PageSize { get; set; }

    public int TotalCount { get; set; }

    public int TotalPages { get; set; }

    public bool HasNextPage { get; set; }
}
