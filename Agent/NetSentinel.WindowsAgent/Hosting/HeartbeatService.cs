using NetSentinel.WindowsAgent.Configuration;
using NetSentinel.WindowsAgent.Delivery;
using NetSentinel.WindowsAgent.Engine;
using NetSentinel.WindowsAgent.Health;
using NetSentinel.WindowsAgent.Network;
using NetSentinel.WindowsAgent.Queue;

namespace NetSentinel.WindowsAgent.Hosting;

/// <summary>
/// Reports the Agent's observed state to the existing backend. Heartbeat
/// success/failure drives backend connectivity state, but never changes local
/// queued-event retention. Operator interface requests are validated against
/// the Agent's own freshly enumerated interfaces.
/// </summary>
public sealed class HeartbeatService : BackgroundService
{
    private readonly AgentOptions _options;
    private readonly AgentState _state;
    private readonly NetworkInterfaceManager _interfaces;
    private readonly SqliteEventQueue _queue;
    private readonly BackendClient _backend;
    private readonly SuricataProcessManager _engine;
    private readonly ILogger<HeartbeatService> _logger;

    private DateTimeOffset _lastFailureLogAt = DateTimeOffset.MinValue;

    public HeartbeatService(
        IOptions<AgentOptions> options,
        AgentState state,
        NetworkInterfaceManager interfaces,
        SqliteEventQueue queue,
        BackendClient backend,
        SuricataProcessManager engine,
        ILogger<HeartbeatService> logger)
    {
        _options = options.Value;
        _state = state;
        _interfaces = interfaces;
        _queue = queue;
        _backend = backend;
        _engine = engine;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(
        CancellationToken stoppingToken)
    {
        _logger.LogInformation(
            "Heartbeat reporting started for sensor {SensorId} every {Interval} seconds.",
            _options.SensorId,
            _options.HeartbeatIntervalSeconds);

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                var interfaces = _interfaces.GetInterfaces(
                    forceRefresh: true);

                var stats = await _queue.GetStatsAsync(stoppingToken);
                _state.UpdateQueue(stats);

                var heartbeat = _state.BuildHeartbeat(
                    _options,
                    interfaces,
                    stats);

                var result = await _backend.PostHeartbeatAsync(
                    heartbeat,
                    stoppingToken);

                if (result.IsSuccess)
                {
                    _state.SetBackendState(true);
                    _state.ClearError("Backend");

                    ApplyDesiredInterface(
                        result.Response?.DesiredInterfaceId);
                }
                else
                {
                    _state.SetBackendState(
                        false,
                        result.Message);

                    _state.ReportError(
                        "Backend",
                        result.Message);

                    if (DateTimeOffset.UtcNow - _lastFailureLogAt >
                        TimeSpan.FromMinutes(1))
                    {
                        _lastFailureLogAt = DateTimeOffset.UtcNow;

                        _logger.LogWarning(
                            "Heartbeat delivery failed ({Kind}); the Agent remains active and queued events are retained. {Message}",
                            result.Kind,
                            result.Message);
                    }
                }
            }
            catch (OperationCanceledException)
                when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _state.SetBackendState(false, ex.Message);
                _state.ReportError("Heartbeat", ex.Message);

                _logger.LogError(
                    ex,
                    "Unexpected heartbeat error.");
            }

            try
            {
                await Task.Delay(
                    TimeSpan.FromSeconds(
                        Math.Clamp(
                            _options.HeartbeatIntervalSeconds,
                            5,
                            3600)),
                    stoppingToken);
            }
            catch (OperationCanceledException)
                when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
        }
    }

    private void ApplyDesiredInterface(string? desiredInterfaceId)
    {
        if (string.IsNullOrWhiteSpace(desiredInterfaceId))
        {
            return;
        }

        var current = _state.Interface;

        if (current != null &&
            string.Equals(
                current.NpcapDeviceName,
                desiredInterfaceId,
                StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        var desired = _interfaces.FindById(desiredInterfaceId);

        if (desired == null)
        {
            _state.ReportError(
                "Interface",
                $"The backend requested interface '{desiredInterfaceId}', but the Agent has not enumerated that interface. The request was ignored.");

            return;
        }

        if (!desired.IsUp || !desired.SupportsCapture)
        {
            _state.ReportError(
                "Interface",
                $"The backend requested interface '{desired.Name}', but it is not currently up and capture-capable. The request was ignored.");

            return;
        }

        _engine.RequestInterfaceChange(desired);

        _logger.LogInformation(
            "Backend requested capture interface {Name} ({Id}); the engine supervisor will validate and apply it.",
            desired.Name,
            desired.NpcapDeviceName);
    }
}
