using NetSentinel.API.Services;
using NetSentinel.API.Services.Interfaces;

namespace NetSentinel.API.Tests;

public sealed class SnortIngestionMonitorTests
{
    [Fact]
    public void Disabled_state_is_explicit()
    {
        var monitor = new SnortIngestionMonitor();

        monitor.MarkDisabled();

        var snapshot = monitor.GetSnapshot();
        Assert.False(snapshot.Enabled);
        Assert.False(snapshot.WatcherActive);
        Assert.Equal("Disabled", snapshot.State);
    }

    [Fact]
    public void Watcher_reports_waiting_then_watching_without_claiming_engine_state()
    {
        var monitor = new SnortIngestionMonitor();

        monitor.MarkStarted();
        monitor.MarkPoll(logFileExists: false);
        Assert.Equal("WaitingForLogFile", monitor.GetSnapshot().State);

        monitor.MarkPoll(logFileExists: true);
        var snapshot = monitor.GetSnapshot();

        Assert.True(snapshot.WatcherActive);
        Assert.True(snapshot.LogFileExists);
        Assert.Equal("WatchingLogFile", snapshot.State);
        Assert.Null(snapshot.LastAlertAtUtc);
    }

    [Fact]
    public void Processed_alert_updates_last_alert_and_counter()
    {
        var monitor = new SnortIngestionMonitor();
        monitor.MarkStarted();

        monitor.MarkAlertProcessed(42);

        var snapshot = monitor.GetSnapshot();
        Assert.Equal(42, snapshot.LastProcessedAlertId);
        Assert.Equal(1, snapshot.ProcessedAlertsThisRun);
        Assert.NotNull(snapshot.LastAlertAtUtc);
    }

    [Fact]
    public void Error_is_recorded_without_faking_recovery()
    {
        var monitor = new SnortIngestionMonitor();
        monitor.MarkStarted();

        monitor.MarkError("Synthetic ingestion failure");

        var snapshot = monitor.GetSnapshot();
        Assert.Equal("Error", snapshot.State);
        Assert.Equal("Synthetic ingestion failure", snapshot.LastError);
        Assert.NotNull(snapshot.LastErrorAtUtc);
    }
}
