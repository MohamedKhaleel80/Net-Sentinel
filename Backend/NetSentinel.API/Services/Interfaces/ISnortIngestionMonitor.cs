namespace NetSentinel.API.Services.Interfaces;

public sealed record SnortIngestionSnapshot(
    bool Enabled,
    bool WatcherActive,
    string State,
    bool LogFileExists,
    DateTimeOffset? StartedAtUtc,
    DateTimeOffset? LastPollAtUtc,
    DateTimeOffset? LastAlertAtUtc,
    long? LastProcessedAlertId,
    int ProcessedAlertsThisRun,
    string? LastError,
    DateTimeOffset? LastErrorAtUtc);

public interface ISnortIngestionMonitor
{
    void MarkDisabled();

    void MarkStarted();

    void MarkStopped();

    void MarkPoll(bool logFileExists);

    void MarkAlertProcessed(long alertId);

    void MarkError(string message);

    SnortIngestionSnapshot GetSnapshot();
}
