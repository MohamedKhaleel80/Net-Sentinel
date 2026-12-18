using NetSentinel.WindowsAgent.Configuration;
using NetSentinel.WindowsAgent.Engine;
using NetSentinel.WindowsAgent.Health;
using NetSentinel.WindowsAgent.Network;

namespace NetSentinel.WindowsAgent.Hosting;

/// <summary>
/// Owns the Suricata lifecycle. Starts the engine, detects crashes, applies
/// bounded exponential backoff, refuses to restart-loop an invalid
/// configuration, rejects a second concurrent engine, and revalidates the
/// selected interface on every cycle.
/// </summary>
public sealed class EngineSupervisorService : BackgroundService
{
    private readonly AgentOptions _options;
    private readonly SuricataProcessManager _engine;
    private readonly NetworkInterfaceManager _interfaces;
    private readonly AgentState _state;
    private readonly RulesetVersionProvider _ruleset;
    private readonly ILogger<EngineSupervisorService> _logger;

    public EngineSupervisorService(
        IOptions<AgentOptions> options,
        SuricataProcessManager engine,
        NetworkInterfaceManager interfaces,
        AgentState state,
        RulesetVersionProvider ruleset,
        ILogger<EngineSupervisorService> logger)
    {
        _options = options.Value;
        _engine = engine;
        _interfaces = interfaces;
        _state = state;
        _ruleset = ruleset;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(
        CancellationToken stoppingToken)
    {
        var pollDelay = TimeSpan.FromSeconds(
            Math.Clamp(_options.EnginePollIntervalSeconds, 1, 60));

        var failures = 0;
        var nextStartAt = DateTimeOffset.MinValue;
        var configurationValid = false;
        var configurationStamp = DateTime.MinValue;

        _state.SetEngine(EngineSnapshot.Initial);
        _state.SetRulesetVersion(_ruleset.GetVersion());

        try
        {
            await _engine.GetVersionAsync(stoppingToken);
        }
        catch (OperationCanceledException)
            when (stoppingToken.IsCancellationRequested)
        {
            return;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(
                ex,
                "Suricata version detection failed; engine supervision will continue.");
        }

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                var interfaces = _interfaces.GetInterfaces();

                var requested = _engine.ConsumeInterfaceChange();

                if (requested != null)
                {
                    var fresh = _interfaces.FindById(requested.Id);

                    if (fresh is { IsUp: true, SupportsCapture: true })
                    {
                        if (_engine.IsRunning)
                        {
                            await _engine.StopAsync(stoppingToken);
                        }

                        _state.SetInterface(fresh);
                        _interfaces.PersistSelection(fresh);
                        failures = 0;
                        nextStartAt = DateTimeOffset.MinValue;
                        configurationValid = false;

                        _logger.LogInformation(
                            "Applying operator-selected capture interface {Name} ({Id}).",
                            fresh.Name,
                            fresh.NpcapDeviceName);
                    }
                    else
                    {
                        _state.ReportError(
                            "Interface",
                            $"The requested interface '{requested.Name}' is not currently up. The current interface was left unchanged.");
                    }
                }

                var selected = _state.Interface
                    ?? _interfaces.SelectInterface();

                if (selected == null)
                {
                    _state.ReportError(
                        "Capture",
                        "No up capture-capable network interface is available. Verify the adapter and Npcap, then select an interface.");

                    await DelayAsync(
                        TimeSpan.FromSeconds(10),
                        stoppingToken);
                    continue;
                }

                var freshSelected = _interfaces.FindById(selected.Id);

                if (freshSelected == null ||
                    !freshSelected.IsUp)
                {
                    if (_engine.IsRunning)
                    {
                        await _engine.StopAsync(stoppingToken);
                    }

                    _state.SetInterface(null);
                    _state.ReportError(
                        "Capture",
                        $"The selected capture interface '{selected.Name}' is no longer up. Capture is stopped until an interface is available.");

                    await DelayAsync(
                        TimeSpan.FromSeconds(15),
                        stoppingToken);
                    continue;
                }

                _state.SetInterface(freshSelected);

                if (_engine.IsRunning)
                {
                    if (_engine.Snapshot.StartedAtUtc is { } startedAt &&
                        DateTimeOffset.UtcNow - startedAt > TimeSpan.FromSeconds(60))
                    {
                        failures = 0;
                    }

                    _state.SetEngine(_engine.Snapshot);

                    await DelayAsync(pollDelay, stoppingToken);
                    continue;
                }

                if (DateTimeOffset.UtcNow < nextStartAt)
                {
                    await DelayAsync(pollDelay, stoppingToken);
                    continue;
                }

                var configPath = AgentPathResolver.ResolveAgainstDataRoot(
                    _options,
                    _options.Suricata.ConfigPath,
                    "Agent:Suricata:ConfigPath");

                var currentStamp = File.Exists(configPath)
                    ? File.GetLastWriteTimeUtc(configPath)
                    : DateTime.MinValue;

                if (!configurationValid ||
                    currentStamp != configurationStamp)
                {
                    var validation = await _engine.ValidateConfigurationAsync(
                        stoppingToken);

                    configurationValid = validation.IsValid;
                    configurationStamp = currentStamp;

                    if (!configurationValid)
                    {
                        nextStartAt = DateTimeOffset.UtcNow.AddSeconds(
                            Math.Max(
                                30,
                                _options.Suricata.InvalidConfigurationRetrySeconds));

                        _state.ReportError(
                            "Suricata configuration",
                            validation.Message + " The engine is not started repeatedly while the configuration is invalid.");

                        _logger.LogError(
                            "Suricata configuration is invalid; engine start is paused for {RetrySeconds} seconds. {Message}",
                            _options.Suricata.InvalidConfigurationRetrySeconds,
                            validation.Message);

                        await DelayAsync(pollDelay, stoppingToken);
                        continue;
                    }
                }

                var npcap = _interfaces.DetectNpcap();

                if (!npcap.IsAvailable)
                {
                    _state.ReportError(
                        "Npcap",
                        npcap.Summary);

                    nextStartAt = DateTimeOffset.UtcNow.AddSeconds(60);

                    await DelayAsync(
                        TimeSpan.FromSeconds(10),
                        stoppingToken);
                    continue;
                }

                var started = await _engine.StartAsync(
                    freshSelected,
                    failures,
                    stoppingToken);

                if (started)
                {
                    failures = 0;
                    nextStartAt = DateTimeOffset.MinValue;
                    _state.ClearError("Suricata");
                    _state.SetEngine(_engine.Snapshot);
                }
                else
                {
                    failures++;
                    var delay = Backoff(failures);

                    nextStartAt = DateTimeOffset.UtcNow.Add(delay);

                    _state.ReportError(
                        "Suricata",
                        $"The engine did not start. Retry {failures} is scheduled in {delay.TotalSeconds:0} seconds.");

                    _logger.LogWarning(
                        "Suricata start failed (attempt {Attempts}). Next attempt in {DelaySeconds} seconds.",
                        failures,
                        delay.TotalSeconds);
                }
            }
            catch (OperationCanceledException)
                when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                failures++;
                var delay = Backoff(failures);
                nextStartAt = DateTimeOffset.UtcNow.Add(delay);

                _logger.LogError(
                    ex,
                    "Engine supervision encountered an unexpected error.");

                _state.ReportError(
                    "Engine supervision",
                    ex.Message);
            }

            await DelayAsync(pollDelay, stoppingToken);
        }

        try
        {
            await _engine.StopAsync(CancellationToken.None);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(
                ex,
                "Suricata could not be stopped cleanly during Agent shutdown.");
        }
    }

    private TimeSpan Backoff(int failures)
    {
        var exponent = Math.Clamp(failures - 1, 0, 10);
        var seconds = Math.Min(
            _options.Suricata.MaxRestartBackoffSeconds,
            _options.Suricata.BaseRestartBackoffSeconds *
            Math.Pow(2, exponent));

        var jitter = Random.Shared.NextDouble() * 0.2 + 0.9;

        return TimeSpan.FromSeconds(
            Math.Max(
                _options.Suricata.BaseRestartBackoffSeconds,
                seconds * jitter));
    }

    private static async Task DelayAsync(
        TimeSpan delay,
        CancellationToken cancellationToken)
    {
        try
        {
            await Task.Delay(delay, cancellationToken);
        }
        catch (OperationCanceledException)
            when (cancellationToken.IsCancellationRequested)
        {
            // Normal shutdown.
        }
    }
}
