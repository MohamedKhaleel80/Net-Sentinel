namespace NetSentinel.API.DTOs.Snort;

public class SnortHealthResponse
{
    public bool Enabled { get; set; }

    public bool WatcherActive { get; set; }

    /// <summary>
    /// Disabled, Starting, WatchingLogFile, WaitingForLogFile, Error, Stopped.
    /// This describes the log-ingestion watcher, not the Snort engine process.
    /// </summary>
    public string IngestionState { get; set; } = "Starting";

    public bool LogFileConfigured { get; set; }

    public string? LogFileName { get; set; }

    public bool LogFileExists { get; set; }

    public DateTimeOffset? StartedAtUtc { get; set; }

    public DateTimeOffset? LastPollAtUtc { get; set; }

    public DateTimeOffset? LastAlertAtUtc { get; set; }

    public long? LastProcessedAlertId { get; set; }

    public int ProcessedAlertsThisRun { get; set; }

    public string? LastError { get; set; }

    public DateTimeOffset? LastErrorAtUtc { get; set; }

    /// <summary>
    /// Snort engine state cannot be verified by the current architecture.
    /// The value is therefore always NotMonitored rather than a guessed
    /// "running" or "stopped".
    /// </summary>
    public string EngineState { get; set; } = "NotMonitored";

    public bool EngineStateVerified { get; set; }

    public bool Healthy { get; set; }

    public string Message { get; set; } = string.Empty;

    public DateTimeOffset CheckedAtUtc { get; set; }
}
