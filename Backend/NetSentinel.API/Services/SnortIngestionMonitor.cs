using NetSentinel.API.Services.Interfaces;

namespace NetSentinel.API.Services;

/// <summary>
/// Tracks only what the backend can actually observe about the Snort JSON log
/// pipeline. It deliberately does not claim that the Snort engine process is
/// running: this service supervises a file watcher, not the sensor.
/// </summary>
public sealed class SnortIngestionMonitor : ISnortIngestionMonitor
{
    private readonly object _gate = new();

    private bool _enabled;
    private bool _watcherActive;
    private string _state = "Starting";
    private bool _logFileExists;
    private DateTimeOffset? _startedAtUtc;
    private DateTimeOffset? _lastPollAtUtc;
    private DateTimeOffset? _lastAlertAtUtc;
    private long? _lastProcessedAlertId;
    private int _processedAlertsThisRun;
    private string? _lastError;
    private DateTimeOffset? _lastErrorAtUtc;

    public void MarkDisabled()
    {
        lock (_gate)
        {
            _enabled = false;
            _watcherActive = false;
            _state = "Disabled";
        }
    }

    public void MarkStarted()
    {
        lock (_gate)
        {
            _enabled = true;
            _watcherActive = true;
            _state = "Starting";
            _startedAtUtc = DateTimeOffset.UtcNow;
            _processedAlertsThisRun = 0;
            _lastError = null;
            _lastErrorAtUtc = null;
        }
    }

    public void MarkStopped()
    {
        lock (_gate)
        {
            if (!_enabled)
            {
                _state = "Disabled";
                return;
            }

            _watcherActive = false;
            _state = "Stopped";
        }
    }

    public void MarkPoll(bool logFileExists)
    {
        lock (_gate)
        {
            _lastPollAtUtc = DateTimeOffset.UtcNow;
            _logFileExists = logFileExists;

            if (!_watcherActive)
            {
                return;
            }

            if (_lastErrorAtUtc.HasValue &&
                _lastErrorAtUtc.Value > DateTimeOffset.UtcNow.AddMinutes(-1))
            {
                _state = "Error";
                return;
            }

            _state = logFileExists
                ? "WatchingLogFile"
                : "WaitingForLogFile";
        }
    }

    public void MarkAlertProcessed(long alertId)
    {
        lock (_gate)
        {
            _lastAlertAtUtc = DateTimeOffset.UtcNow;
            _lastProcessedAlertId = alertId;
            _processedAlertsThisRun++;
        }
    }

    public void MarkError(string message)
    {
        lock (_gate)
        {
            _lastError = Truncate(message, 500);
            _lastErrorAtUtc = DateTimeOffset.UtcNow;
            _state = "Error";
        }
    }

    public SnortIngestionSnapshot GetSnapshot()
    {
        lock (_gate)
        {
            return new SnortIngestionSnapshot(
                Enabled: _enabled,
                WatcherActive: _watcherActive,
                State: _state,
                LogFileExists: _logFileExists,
                StartedAtUtc: _startedAtUtc,
                LastPollAtUtc: _lastPollAtUtc,
                LastAlertAtUtc: _lastAlertAtUtc,
                LastProcessedAlertId: _lastProcessedAlertId,
                ProcessedAlertsThisRun: _processedAlertsThisRun,
                LastError: _lastError,
                LastErrorAtUtc: _lastErrorAtUtc);
        }
    }

    private static string Truncate(string value, int maxLength) =>
        value.Length <= maxLength
            ? value
            : value[..maxLength];
}
