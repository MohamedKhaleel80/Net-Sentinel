using NetSentinel.WindowsAgent.Configuration;
using NetSentinel.WindowsAgent.Events;
using NetSentinel.WindowsAgent.Health;
using NetSentinel.WindowsAgent.Queue;

namespace NetSentinel.WindowsAgent.Hosting;

/// <summary>
/// Reads complete EVE lines, parses them, records capture evidence and queues
/// normalized alert events durably. The checkpoint is committed only after the
/// outbox transaction succeeds.
/// </summary>
public sealed class EveIngestionService : BackgroundService
{
    private const int MaxLinesPerCycle = 250;
    private const int MaxBytesPerCycle = 1024 * 1024;

    private readonly AgentOptions _options;
    private readonly EveJsonReader _reader;
    private readonly SqliteEventQueue _queue;
    private readonly AgentState _state;
    private readonly ILogger<EveIngestionService> _logger;

    private DateTimeOffset _lastQueueRefreshAt = DateTimeOffset.MinValue;
    private DateTimeOffset _lastParseErrorAt = DateTimeOffset.MinValue;
    private long _invalidLineCount;

    public EveIngestionService(
        IOptions<AgentOptions> options,
        EveJsonReader reader,
        SqliteEventQueue queue,
        AgentState state,
        ILogger<EveIngestionService> logger)
    {
        _options = options.Value;
        _reader = reader;
        _queue = queue;
        _state = state;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(
        CancellationToken stoppingToken)
    {
        await _queue.InitializeAsync(stoppingToken);

        _logger.LogInformation(
            "EVE ingestion started for {Path}. The reader accepts complete lines only and checkpoints after durable queue commits.",
            _reader.Path);

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                if (DateTimeOffset.UtcNow - _lastQueueRefreshAt >
                    TimeSpan.FromSeconds(5))
                {
                    _state.UpdateQueue(
                        await _queue.GetStatsAsync(stoppingToken));

                    _lastQueueRefreshAt = DateTimeOffset.UtcNow;
                }

                var queueStats = _state.Queue;

                if (queueStats.Pending >= queueStats.Capacity)
                {
                    _state.ReportError(
                        "Queue",
                        $"The outbox holds {queueStats.Pending} pending events, at its capacity of {queueStats.Capacity}. EVE ingestion is paused; unread data remains in the EVE file and no pending event was deleted.");

                    await Task.Delay(
                        TimeSpan.FromSeconds(5),
                        stoppingToken);
                    continue;
                }

                var batch = await _reader.ReadAsync(
                    MaxLinesPerCycle,
                    MaxBytesPerCycle,
                    stoppingToken);

                if (batch.Lines.Count == 0)
                {
                    ReportReaderError();

                    await Task.Delay(
                        TimeSpan.FromMilliseconds(
                            Math.Clamp(
                                _options.EvePollIntervalMilliseconds,
                                100,
                                60_000)),
                        stoppingToken);
                    continue;
                }

                var pending = new List<PendingEvent>();
                var parsed = 0;

                foreach (var line in batch.Lines)
                {
                    if (!EveEventFactory.TryParse(
                        line,
                        out var evt,
                        out var error) ||
                        evt == null)
                    {
                        _invalidLineCount++;
                        ReportParseError(error);

                        _logger.LogDebug(
                            "Ignored an invalid EVE line: {Error}",
                            error);
                        continue;
                    }

                    parsed++;
                    _state.RecordEvent(evt);

                    if (!string.Equals(
                        evt.EventType,
                        "alert",
                        StringComparison.OrdinalIgnoreCase))
                    {
                        // Flow/DNS/HTTP/TLS/stats events contribute to
                        // capture evidence and health. They are not stored as
                        // alerts; the backend accepts, but does not persist,
                        // non-alert events if they are ever forwarded.
                        continue;
                    }

                    var agentEvent = evt.ToAgentEvent(
                        _options.SensorId,
                        "suricata");

                    if (string.IsNullOrWhiteSpace(agentEvent.Fingerprint) ||
                        !EventIdentity.TryParseTimestamp(
                            evt.Timestamp,
                            out var occurredAt))
                    {
                        _invalidLineCount++;
                        ReportParseError(
                            "An alert event had an invalid timestamp and was not queued.");

                        continue;
                    }

                    pending.Add(new PendingEvent(
                        agentEvent.Fingerprint,
                        evt.EventType,
                        occurredAt,
                        agentEvent));
                }

                if (pending.Count > 0)
                {
                    var added = await _queue.EnqueueAsync(
                        pending,
                        stoppingToken);

                    _logger.LogDebug(
                        "Queued {Added} new alert event(s) from {Parsed} EVE event(s); {Duplicates} duplicate(s) ignored.",
                        added,
                        parsed,
                        pending.Count - added);
                }

                // The checkpoint advances only after every alert in this
                // batch is durable in SQLite. A crash before this point
                // replays the EVE tail; backend fingerprinting makes that
                // idempotent.
                _reader.Commit(batch.ConsumedPosition);

                var stats = await _queue.GetStatsAsync(stoppingToken);
                _state.UpdateQueue(stats);
                _lastQueueRefreshAt = DateTimeOffset.UtcNow;

                if (batch.Lines.Count < MaxLinesPerCycle)
                {
                    await Task.Delay(
                        TimeSpan.FromMilliseconds(
                            Math.Clamp(
                                _options.EvePollIntervalMilliseconds,
                                100,
                                60_000)),
                        stoppingToken);
                }
            }
            catch (OperationCanceledException)
                when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (QueueCapacityExceededException ex)
            {
                _state.ReportError("Queue", ex.Message);

                _logger.LogWarning(
                    "EVE ingestion paused: {Message}",
                    ex.Message);

                await Task.Delay(
                    TimeSpan.FromSeconds(5),
                    stoppingToken);
            }
            catch (Exception ex)
            {
                _state.ReportError(
                    "EVE ingestion",
                    ex.Message);

                _logger.LogError(
                    ex,
                    "Unexpected EVE ingestion error. The checkpoint was not advanced for the failed batch.");

                await Task.Delay(
                    TimeSpan.FromSeconds(5),
                    stoppingToken);
            }
        }
    }

    private void ReportReaderError()
    {
        if (!string.IsNullOrWhiteSpace(_reader.LastError))
        {
            _state.ReportError("EVE", _reader.LastError!);
        }
    }

    private void ReportParseError(string? error)
    {
        if (string.IsNullOrWhiteSpace(error))
        {
            return;
        }

        if (DateTimeOffset.UtcNow - _lastParseErrorAt <
            TimeSpan.FromSeconds(30))
        {
            return;
        }

        _lastParseErrorAt = DateTimeOffset.UtcNow;

        _state.ReportError(
            "EVE parse",
            $"{error} Invalid lines ignored: {_invalidLineCount}.");

        _logger.LogWarning(
            "EVE JSON parse error: {Error}",
            error);
    }
}
