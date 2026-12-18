namespace NetSentinel.WindowsAgent.Analysis;

/// <summary>
/// Agent-side copy of the backend's allowlisted offline-analysis contract.
/// Only these fields cross the boundary; raw EVE lines and packet payloads are
/// never uploaded.
/// </summary>
public sealed class OfflineAnalysisResult
{
    public int AnalysisVersion { get; set; } = 1;

    public string Engine { get; set; } = "suricata";

    public string? EngineVersion { get; set; }

    public OfflineAnalysisFile? SourceFile { get; set; }

    public OfflineAnalysisCapture? Capture { get; set; }

    public OfflineAnalysisSummary? Summary { get; set; }

    public List<OfflineAnalysisFinding> Findings { get; set; } = new();

    public List<OfflineAnalysisTalker> TopTalkers { get; set; } = new();

    public List<OfflineAnalysisNameCount> DnsQueries { get; set; } = new();

    public List<OfflineAnalysisNameCount> HttpHosts { get; set; } = new();

    public List<OfflineAnalysisNameCount> TlsServerNames { get; set; } = new();

    public List<string> Notes { get; set; } = new();
}

public sealed class OfflineAnalysisFile
{
    public string? Name { get; set; }

    public long? SizeBytes { get; set; }

    public string? Sha256 { get; set; }
}

public sealed class OfflineAnalysisCapture
{
    public DateTimeOffset? FirstEventAtUtc { get; set; }

    public DateTimeOffset? LastEventAtUtc { get; set; }

    public double? DurationSeconds { get; set; }

    public long? PacketsAnalyzed { get; set; }

    public long? BytesAnalyzed { get; set; }
}

public sealed class OfflineAnalysisSummary
{
    public long FlowCount { get; set; }

    public long DnsCount { get; set; }

    public long HttpCount { get; set; }

    public long TlsCount { get; set; }

    public long AlertCount { get; set; }

    public long UniqueSourceIpCount { get; set; }

    public long UniqueDestinationIpCount { get; set; }
}

public sealed class OfflineAnalysisFinding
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

public sealed class OfflineAnalysisTalker
{
    public string? Ip { get; set; }

    public long Bytes { get; set; }

    public long Packets { get; set; }

    public string? Direction { get; set; }
}

public sealed class OfflineAnalysisNameCount
{
    public string? Name { get; set; }

    public long Count { get; set; }
}
