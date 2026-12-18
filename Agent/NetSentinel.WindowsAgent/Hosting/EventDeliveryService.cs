using NetSentinel.WindowsAgent.Configuration;
using NetSentinel.WindowsAgent.Delivery;
using NetSentinel.WindowsAgent.Health;
using NetSentinel.WindowsAgent.Queue;

namespace NetSentinel.WindowsAgent.Hosting;

/// <summary>
/// Delivers queued alerts with batching, idempotent retries, bounded
/// exponential backoff, authentication failure isolation and permanent-error
/// dead-lettering. Pending events are never dropped because the API is down.
/// </summary>
public sealed class EventDeliveryService : BackgroundService
{
    private readonly AgentOptions _options;
    private readonly SqliteEventQueue _queue;
    private readonly BackendClient _backend;
    private readonly AgentState _state;
    private readonly ILogger<EventDeliveryService> _logger;

    public EventDeliveryService(
        IOptions<AgentOptions> options,
        SqliteEventQueue queue,
        BackendClient backend,
        AgentState state,
        ILogger<EventDeliveryService> logger)
    {
        _options = options.Value;
        _queue = queue;
        _backend = backend;
        _state = state;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(
        CancellationToken stoppingToken)
    {
        var nextCleanupAt = DateTimeOffset.UtcNow.AddMinutes(
            Math.Max(1, _options.Queue.CleanupIntervalMinutes));

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                if (DateTimeOffset.UtcNow >= nextCleanupAt)
                {
                    await _queue.CleanupAsync(stoppingToken);
                    nextCleanupAt = DateTimeOffset.UtcNow.AddMinutes(
                        Math.Max(1, _options.Queue.CleanupIntervalMinutes));
                }

                var stats = await _queue.GetStatsAsync(stoppingToken);
                _state.UpdateQueue(stats);

                var batch = await _queue.GetPendingAsync(
                    Math.Clamp(_options.Backend.BatchSize, 1, 500),
                    stoppingToken);

                if (batch.Count == 0)
                {
                    await Task.Delay(
                        TimeSpan.FromSeconds(1),
                        stoppingToken);
                    continue;
                }

                var engine = _state.Engine;

                var request = new AgentEventBatch
                {
                    SensorId = _options.SensorId,
                    AgentVersion = typeof(EventDeliveryService).Assembly
                        .GetName()
                        .Version?
                        .ToString(),
                    Engine = "suricata",
                    EngineVersion = engine.Version,
                    Events = batch
                        .Select(x => x.Event)
                        .ToList()
                };

                var result = await _backend.PostEventsAsync(
                    request,
                    stoppingToken);

                if (result.IsSuccess)
                {
                    _state.SetBackendState(true);
                    _state.ClearError("Backend");

                    var response = result.Response;
                    var rejected = response?.Rejected
                        ?? new List<AgentRejectedEvent>();

                    var rejectedByIndex = rejected
                        .Where(x => x.Index >= 0 && x.Index < batch.Count)
                        .ToDictionary(x => x.Index);

                    var deliveredIds = new List<long>();
                    var deadLettered = 0;
                    var retryIds = new List<long>();

                    for (var index = 0; index < batch.Count; index++)
                    {
                        if (rejectedByIndex.TryGetValue(index, out var rejection))
                        {
                            if (rejection.Permanent)
                            {
                                await _queue.MarkDeadLetterAsync(
                                    batch[index].Id,
                                    rejection.Reason,
                                    stoppingToken);

                                deadLettered++;
                            }
                            else
                            {
                                retryIds.Add(batch[index].Id);
                            }
                        }
                        else
                        {
                            deliveredIds.Add(batch[index].Id);
                        }
                    }

                    await _queue.MarkDeliveredAsync(
                        deliveredIds,
                        stoppingToken);

                    _state.RecordDelivered(deliveredIds.Count);

                    if (retryIds.Count > 0)
                    {
                        var attempts = batch.Max(x => x.Attempts) + 1;
                        var delay = Backoff(attempts);

                        await _queue.MarkRetryAsync(
                            retryIds,
                            "The backend returned a retryable per-event rejection.",
                            attempts,
                            DateTimeOffset.UtcNow.Add(delay),
                            stoppingToken);
                    }

                    if (deadLettered > 0)
                    {
                        _state.ReportError(
                            "Backend validation",
                            $"{deadLettered} event(s) were rejected permanently and retained as local dead letters. No pending event was discarded.");
                    }

                    _logger.LogInformation(
                        "Delivered {Delivered} IDS event(s); backend stored {Stored}, duplicates {Duplicates}, ignored {Ignored}, rejected {Rejected}.",
                        deliveredIds.Count,
                        response?.AlertsStored ?? 0,
                        response?.Duplicates ?? 0,
                        response?.Ignored ?? 0,
                        deadLettered);

                    var updated = await _queue.GetStatsAsync(stoppingToken);
                    _state.UpdateQueue(updated);

                    continue;
                }

                _state.SetBackendState(false, result.Message);
                _state.ReportError("Backend", result.Message);

                if (result.Kind == BackendCallKind.AuthenticationFailure)
                {
                    // Never discard events because credentials are wrong.
                    // Retry slowly so a corrected key is picked up without
                    // hammering the backend.
                    await _queue.MarkRetryAsync(
                        batch.Select(x => x.Id).ToList(),
                        result.Message,
                        batch.Max(x => x.Attempts) + 1,
                        DateTimeOffset.UtcNow.AddMinutes(1),
                        stoppingToken);

                    _logger.LogError(
                        "IDS delivery paused: the backend rejected the Agent credentials. Queued events remain durable.");

                    await Task.Delay(
                        TimeSpan.FromSeconds(30),
                        stoppingToken);
                    continue;
                }

                if (result.Kind == BackendCallKind.PermanentFailure)
                {
                    foreach (var item in batch)
                    {
                        await _queue.MarkDeadLetterAsync(
                            item.Id,
                            result.Message,
                            stoppingToken);
                    }

                    _state.ReportError(
                        "Backend validation",
                        $"The backend permanently rejected a batch of {batch.Count} event(s). They are retained locally as dead letters: {result.Message}");

                    _logger.LogError(
                        "A batch of {Count} events was permanently rejected by the backend and moved to local dead letters. {Message}",
                        batch.Count,
                        result.Message);

                    continue;
                }

                var retryDelay = Backoff(batch.Max(x => x.Attempts) + 1);

                await _queue.MarkRetryAsync(
                    batch.Select(x => x.Id).ToList(),
                    result.Message,
                    batch.Max(x => x.Attempts) + 1,
                    DateTimeOffset.UtcNow.Add(retryDelay),
                    stoppingToken);

                _logger.LogWarning(
                    "IDS delivery failed ({Kind}). {Count} event(s) remain queued; next attempt in {DelaySeconds:0} seconds. {Message}",
                    result.Kind,
                    batch.Count,
                    retryDelay.TotalSeconds,
                    result.Message);

                await Task.Delay(
                    TimeSpan.FromSeconds(
                        Math.Min(10, retryDelay.TotalSeconds)),
                    stoppingToken);
            }
            catch (OperationCanceledException)
                when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (QueueCapacityExceededException ex)
            {
                _state.ReportError("Queue", ex.Message);

                await Task.Delay(
                    TimeSpan.FromSeconds(5),
                    stoppingToken);
            }
            catch (Exception ex)
            {
                _state.ReportError(
                    "Delivery",
                    ex.Message);

                _logger.LogError(
                    ex,
                    "Unexpected error in IDS delivery.");

                await Task.Delay(
                    TimeSpan.FromSeconds(5),
                    stoppingToken);
            }
        }
    }

    private TimeSpan Backoff(int attempts)
    {
        var exponent = Math.Clamp(attempts - 1, 0, 10);
        var seconds = Math.Min(
            _options.Backend.MaxRetryDelaySeconds,
            _options.Backend.BaseRetryDelaySeconds *
            Math.Pow(2, exponent));

        var jitter = Random.Shared.NextDouble() * 0.25 + 0.875;

        return TimeSpan.FromSeconds(Math.Max(1, seconds * jitter));
    }
}
