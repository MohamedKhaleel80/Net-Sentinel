using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Hosting.WindowsServices;
using Microsoft.Extensions.Logging.EventLog;
using NetSentinel.WindowsAgent.Analysis;
using NetSentinel.WindowsAgent.Capture;
using NetSentinel.WindowsAgent.Configuration;
using NetSentinel.WindowsAgent.Delivery;
using NetSentinel.WindowsAgent.Engine;
using NetSentinel.WindowsAgent.Events;
using NetSentinel.WindowsAgent.Health;
using NetSentinel.WindowsAgent.Hosting;
using NetSentinel.WindowsAgent.Logging;
using NetSentinel.WindowsAgent.Network;
using NetSentinel.WindowsAgent.Queue;

[assembly: System.Runtime.Versioning.SupportedOSPlatform("windows")]

var builder = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings
{
    Args = args,
    ContentRootPath = AppContext.BaseDirectory
});

// Existing ASP.NET Core style environment variables are supported, plus an
// optional NETSENTINEL_ prefix for deployment tooling.
builder.Configuration.AddEnvironmentVariables(prefix: "NETSENTINEL_");

builder.Services.AddWindowsService(options =>
{
    options.ServiceName = "NetSentinelWindowsAgent";
});

var agentOptions =
    builder.Configuration
        .GetSection("Agent")
        .Get<AgentOptions>()
    ?? new AgentOptions();

if (string.IsNullOrWhiteSpace(agentOptions.Name))
{
    agentOptions.Name = Environment.MachineName;
}

var validationErrors = AgentConfigurationValidator.Validate(agentOptions);

if (validationErrors.Count > 0)
{
    throw new InvalidOperationException(
        "NetSentinel.WindowsAgent configuration is invalid: " +
        string.Join(" ", validationErrors));
}

// Resolve every persistent path against the single authoritative DataRoot
// before any hosted service or logger is constructed. This removes any
// dependency on the current working directory, the build output directory, or
// the installation directory.
AgentRuntimePaths runtimePaths;

try
{
    runtimePaths = AgentPathResolver.ResolveAndApply(
        agentOptions,
        AppContext.BaseDirectory);

    AgentPathResolver.PrepareDirectories(runtimePaths);
}
catch (Exception ex)
    when (ex is IOException or
          UnauthorizedAccessException or
          InvalidOperationException or
          ArgumentException or
          NotSupportedException)
{
    throw new InvalidOperationException(
        "NetSentinel.WindowsAgent could not initialize its persistent data directory. " +
        ex.Message,
        ex);
}

builder.Services.AddSingleton(runtimePaths);
builder.Services.AddSingleton(Options.Create(agentOptions));
builder.Services.AddSingleton<IAgentSecretProvider, AgentSecretProvider>();

if (WindowsServiceHelpers.IsWindowsService())
{
    builder.Logging.AddEventLog(settings =>
    {
        settings.SourceName = "NetSentinelWindowsAgent";
        settings.LogName = "Application";
    });
}

if (!string.IsNullOrWhiteSpace(agentOptions.Logging.FilePath))
{
    builder.Logging.AddProvider(
        new RollingFileLoggerProvider(
            runtimePaths.AgentLogPath,
            agentOptions.Logging.MaxFileSizeBytes,
            agentOptions.Logging.RetainedFiles,
            agentOptions.Logging.MinimumLevel));
}

builder.Services.AddSingleton<AgentState>();
builder.Services.AddSingleton<NetworkInterfaceManager>();
builder.Services.AddSingleton<RulesetVersionProvider>();
builder.Services.AddSingleton<SuricataProcessManager>();
builder.Services.AddSingleton<SqliteEventQueue>();
builder.Services.AddSingleton<EveJsonReader>();
builder.Services.AddSingleton<BackendClient>();
builder.Services.AddSingleton<EveOfflineAnalyzer>();
builder.Services.AddSingleton<SuricataOfflineRunner>();

builder.Services.AddHostedService<EngineSupervisorService>();
builder.Services.AddHostedService<EveIngestionService>();
builder.Services.AddHostedService<EventDeliveryService>();
builder.Services.AddHostedService<HeartbeatService>();
builder.Services.AddHostedService<CaptureWorkerService>();
builder.Services.AddHostedService<OfflineAnalysisWorkerService>();

var host = builder.Build();

var secrets =
    host.Services.GetRequiredService<IAgentSecretProvider>();

if (string.IsNullOrWhiteSpace(secrets.GetApiKey()))
{
    throw new InvalidOperationException(
        "The IDS Agent API key is not configured. Set NETSENTINEL_IDS_API_KEY, Agent:Backend:ApiKey, or install the DPAPI-protected key file before starting the service.");
}

var startupLogger =
    host.Services
        .GetRequiredService<ILoggerFactory>()
        .CreateLogger("NetSentinel.WindowsAgent");

startupLogger.LogInformation(
    "NetSentinel Windows Agent starting. SensorId={SensorId}, Backend={Backend}, MonitoringMode={MonitoringMode}.",
    agentOptions.SensorId,
    agentOptions.Backend.BaseUrl,
    agentOptions.MonitoringMode);

startupLogger.LogInformation(
    "Persistent runtime paths: DataRoot={DataRoot}; State={StateDirectory}; Queue={QueuePath}; Checkpoint={CheckpointPath}; AgentLog={AgentLogPath}; Eve={EveJsonPath}; SuricataLogs={SuricataLogDirectory}; InterfaceState={InterfaceSelectionPath}; DeadLetters={DeadLetterStore}.",
    runtimePaths.DataRoot,
    runtimePaths.StateDirectory,
    runtimePaths.QueuePath,
    runtimePaths.CheckpointPath,
    runtimePaths.AgentLogPath,
    runtimePaths.EveJsonPath,
    runtimePaths.SuricataLogDirectory,
    runtimePaths.InterfaceSelectionPath,
    runtimePaths.DeadLetterStore);

await host.RunAsync();

public partial class Program;
