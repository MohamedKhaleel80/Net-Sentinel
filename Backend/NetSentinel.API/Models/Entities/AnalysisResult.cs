namespace NetSentinel.API.Models.Entities;

/// <summary>
/// Structured, sanitized output of an offline analysis. The complete EVE log
/// is never stored here, and raw packet payloads are never included.
/// </summary>
public class AnalysisResult
{
    public Guid Id { get; set; } = Guid.NewGuid();

    public Guid AnalysisJobId { get; set; }

    public AnalysisJob? AnalysisJob { get; set; }

    /// <summary>Structured JSON contract consumed by the mobile client.</summary>
    public string ResultJson { get; set; } = "{}";

    public int AlertCount { get; set; }

    public int HighCount { get; set; }

    public int MediumCount { get; set; }

    public int LowCount { get; set; }

    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
}
