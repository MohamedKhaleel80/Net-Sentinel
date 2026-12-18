namespace NetSentinel.API.DTOs.Analysis;

/// <summary>
/// Sanitized contract for offline analysis output. The backend allowlists and
/// re-serializes these fields; raw EVE lines, packet payloads, HTTP bodies and
/// file samples are explicitly not part of the contract.
/// </summary>
public sealed class AnalysisResultPayload
{
    public int AnalysisVersion { get; set; } = 1;

    public string Engine { get; set; } = "suricata";

    public string? EngineVersion { get; set; }

    public AnalysisFileInfo? SourceFile { get; set; }

    public AnalysisCaptureInfo? Capture { get; set; }

    public AnalysisTrafficSummary? Summary { get; set; }

    public List<AnalysisFindingDto> Findings { get; set; } = new();

    public List<AnalysisTopTalkerDto> TopTalkers { get; set; } = new();

    public List<AnalysisNameCountDto> DnsQueries { get; set; } = new();

    public List<AnalysisNameCountDto> HttpHosts { get; set; } = new();

    public List<AnalysisNameCountDto> TlsServerNames { get; set; } = new();

    public List<string> Notes { get; set; } = new();
}

public sealed class AnalysisFileInfo
{
    public string? Name { get; set; }

    public long? SizeBytes { get; set; }

    public string? Sha256 { get; set; }
}

public sealed class AnalysisCaptureInfo
{
    public DateTimeOffset? FirstEventAtUtc { get; set; }

    public DateTimeOffset? LastEventAtUtc { get; set; }

    public double? DurationSeconds { get; set; }

    public long? PacketsAnalyzed { get; set; }

    public long? BytesAnalyzed { get; set; }
}

public sealed class AnalysisTrafficSummary
{
    public long FlowCount { get; set; }

    public long DnsCount { get; set; }

    public long HttpCount { get; set; }

    public long TlsCount { get; set; }

    public long AlertCount { get; set; }

    public long UniqueSourceIpCount { get; set; }

    public long UniqueDestinationIpCount { get; set; }
}

public sealed class AnalysisFindingDto
{
    public string? Signature { get; set; }

    public long? SignatureId { get; set; }

    public int? Severity { get; set; }

    public string? Category { get; set; }

    public string? Action { get; set; }

    public string? Protocol { get; set; }

    public string? SourceIp { get; set; }

    public int? SourcePort { get; set; }

    public string? DestinationIp { get; set; }

    public int? DestinationPort { get; set; }

    public DateTimeOffset? Timestamp { get; set; }
}

public sealed class AnalysisTopTalkerDto
{
    public string? Ip { get; set; }

    public long Bytes { get; set; }

    public long Packets { get; set; }

    /// <summary>source or destination.</summary>
    public string? Direction { get; set; }
}

public sealed class AnalysisNameCountDto
{
    public string? Name { get; set; }

    public long Count { get; set; }
}
