using System.Diagnostics;
using System.Net.NetworkInformation;
using System.Reflection;
using System.Runtime.InteropServices;
using FirebaseAdmin;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using NetSentinel.API.Data;
using NetSentinel.API.DTOs.Developer;
using NetSentinel.API.DTOs.Ids;
using NetSentinel.API.Models.Entities;
using NetSentinel.API.Models.Settings;
using NetSentinel.API.Services.Interfaces;
using NetSentinel.Ntopng.Models.Traffic;
using NetSentinel.Ntopng.Services;

namespace NetSentinel.API.Services;

/// <summary>
/// Aggregates existing backend, IDS, Agent, ntopng, and Snort observations for
/// the Developer role. This service is read-only and never fabricates a
/// component state: missing telemetry is returned as Unknown or Not Available.
/// </summary>
public sealed class DeveloperDiagnosticsService : IDeveloperDiagnosticsService
{
    private readonly NetSentinelDbContext _dbContext;
    private readonly IIdsService _idsService;
    private readonly ISnortIngestionMonitor _snortMonitor;
    private readonly INtopngClient _ntopngClient;
    private readonly SnortSettings _snortSettings;
    private readonly IdsSettings _idsSettings;
    private readonly FirebaseSettings _firebaseSettings;
    private readonly IHostEnvironment _environment;
    private readonly ILogger<DeveloperDiagnosticsService> _logger;

    public DeveloperDiagnosticsService(
        NetSentinelDbContext dbContext,
        IIdsService idsService,
        ISnortIngestionMonitor snortMonitor,
        INtopngClient ntopngClient,
        IOptions<SnortSettings> snortOptions,
        IOptions<IdsSettings> idsOptions,
        IOptions<FirebaseSettings> firebaseOptions,
        IHostEnvironment environment,
        ILogger<DeveloperDiagnosticsService> logger)
    {
        _dbContext = dbContext;
        _idsService = idsService;
        _snortMonitor = snortMonitor;
        _ntopngClient = ntopngClient;
        _snortSettings = snortOptions.Value;
        _idsSettings = idsOptions.Value;
        _firebaseSettings = firebaseOptions.Value;
        _environment = environment;
        _logger = logger;
    }

    public async Task<DeveloperDiagnosticsResponse> GetAsync(
        CancellationToken cancellationToken = default)
    {
        var now = DateTimeOffset.UtcNow;
        var response = new DeveloperDiagnosticsResponse
        {
            CheckedAtUtc = now
        };

        response.Database = await ReadDatabaseAsync(now, cancellationToken);
        response.Backend = ReadBackend(now, response.Database);
        response.SignalR = ReadSignalR();
        response.Runtime = ReadRuntime(now, response.Backend);

        var idsStatus = await ReadIdsAsync(cancellationToken);
        var activeSensor = idsStatus.Sensors
            .FirstOrDefault(x => x.IsOnline)
            ?? idsStatus.Sensors.FirstOrDefault();

        response.Ids = await ReadIdsDiagnosticsAsync(
            idsStatus,
            activeSensor,
            now,
            cancellationToken);
        response.Agent = ReadAgent(activeSensor, now);
        response.Npcap = ReadNpcap(activeSensor);
        response.Ntopng = await ReadNtopngAsync(cancellationToken);
        response.LegacySnort = ReadLegacySnort();

        return response;
    }

    private async Task<DatabaseDiagnostics> ReadDatabaseAsync(
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        var database = new DatabaseDiagnostics
        {
            Provider = _dbContext.Database.ProviderName ?? "Unknown",
            CheckedAtUtc = now
        };

        try
        {
            database.Connected = await _dbContext.Database
                .CanConnectAsync(cancellationToken);

            if (_dbContext.Database.IsRelational())
            {
                var pending = (await _dbContext.Database
                    .GetPendingMigrationsAsync(cancellationToken))
                    .ToList();
                var applied = (await _dbContext.Database
                    .GetAppliedMigrationsAsync(cancellationToken))
                    .ToList();

                database.PendingMigrationCount = pending.Count;
                database.AppliedMigrationCount = applied.Count;
                database.MigrationState = pending.Count == 0
                    ? "Up to date"
                    : $"Pending ({pending.Count})";
            }
            else
            {
                database.MigrationState = "Not Available (non-relational provider)";
            }

            database.Status = database.Connected == true
                ? database.PendingMigrationCount is > 0
                    ? "Degraded"
                    : "Healthy"
                : "Offline";
        }
        catch (Exception ex)
        {
            database.Connected = false;
            database.Status = "Offline";
            database.ErrorType = ex.GetType().Name;
            database.MigrationState = "Unknown";
            database.Message = "Database connectivity or migration state could not be read.";

            _logger.LogWarning(
                ex,
                "Developer diagnostics could not read database state.");
        }

        return database;
    }

    private BackendDiagnostics ReadBackend(
        DateTimeOffset now,
        DatabaseDiagnostics database)
    {
        var start = GetProcessStartTime();
        var backend = new BackendDiagnostics
        {
            Version = typeof(DeveloperDiagnosticsService).Assembly
                .GetName()
                .Version
                ?.ToString() ?? "Unknown",
            Environment = _environment.EnvironmentName,
            StartedAtUtc = start,
            UptimeSeconds = start.HasValue
                ? Math.Max(0, (long)(now - start.Value).TotalSeconds)
                : null,
            DatabaseConnected = database.Connected,
            DatabaseMigrationState = database.MigrationState,
            AlertServiceStatus = "Registered (not independently probed)",
            SignalRAvailable = true,
            FcmConfigured = _firebaseSettings.Enabled &&
                FirebaseApp.DefaultInstance != null,
            LastSuccessfulHealthCheckUtc = now
        };

        backend.Status = database.Status switch
        {
            "Healthy" => "Healthy",
            "Degraded" => "Degraded",
            "Offline" => "Degraded",
            _ => "Unknown"
        };

        if (database.Status != "Healthy")
        {
            backend.Message =
                "The API is responding, but database health is not fully verified.";
        }

        return backend;
    }

    private static SignalRDiagnostics ReadSignalR() => new()
    {
        Status = "Healthy",
        ServerAvailable = true,
        HubPath = "/hubs/alerts",
        ClientConnectionState = "Reported by mobile client",
        Message =
            "The backend alert hub is mapped. A mobile connection is only proven by the app's local SignalR state."
    };

    private RuntimeDiagnostics ReadRuntime(
        DateTimeOffset now,
        BackendDiagnostics backend)
    {
        var start = backend.StartedAtUtc;

        return new RuntimeDiagnostics
        {
            Status = backend.Status,
            HostName = Environment.MachineName,
            OperatingSystem = RuntimeInformation.OSDescription,
            RuntimeVersion = RuntimeInformation.FrameworkDescription,
            ProcessArchitecture = RuntimeInformation.ProcessArchitecture.ToString(),
            ProcessorCount = Environment.ProcessorCount,
            BackendVersion = backend.Version,
            ActiveNetworkInterface = GetActiveNetworkInterface(),
            DataRootStatus = "Not Available",
            LastRestartAtUtc = start,
            ServiceHealth = backend.Status == "Healthy"
                ? "Backend process and database checks completed."
                : "Backend is running with degraded or unknown dependencies."
        };
    }

    private async Task<IdsStatusResponse> ReadIdsAsync(
        CancellationToken cancellationToken)
    {
        try
        {
            return await _idsService.GetStatusAsync(cancellationToken);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(
                ex,
                "Developer diagnostics could not read IDS status.");

            return new IdsStatusResponse
            {
                OverallStatus = "Unknown",
                CheckedAtUtc = DateTimeOffset.UtcNow,
                Message = "IDS status could not be read."
            };
        }
    }

    private async Task<IdsDiagnostics> ReadIdsDiagnosticsAsync(
        IdsStatusResponse status,
        SensorResponse? active,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        var lastAlert = await ReadLastSuricataAlertAsync(cancellationToken);

        return new IdsDiagnostics
        {
            Status = MapIdsStatus(status.OverallStatus),
            Engine = active?.Engine ?? "suricata",
            EngineVersion = active?.EngineVersion,
            ProcessStatus = active?.Status,
            CaptureStatus = active?.CaptureStatus,
            SelectedInterfaceName = active?.SelectedInterfaceName,
            CaptureInterface = active?.CaptureInterface,
            PacketsCaptured = active?.PacketsCaptured,
            CaptureDrops = active?.CaptureDrops,
            LastAlertAtUtc = lastAlert,
            RulesetVersion = active?.RulesetVersion,
            ActiveRuleset = null,
            LastRuleValidationAtUtc = null,
            LastEngineError = active?.LastError,
            LastEngineErrorAtUtc = active?.LastErrorAtUtc,
            LastHeartbeatAtUtc = active?.LastHeartbeatAtUtc,
            HeartbeatAgeSeconds = HeartbeatAgeSeconds(active?.LastHeartbeatAtUtc, now),
            Message = status.Message,
            Sensors = status.Sensors.Take(20).ToList()
        };
    }

    private AgentDiagnostics ReadAgent(SensorResponse? sensor, DateTimeOffset now)
    {
        var status = sensor == null
            ? "Unknown"
            : !sensor.IsOnline
                ? "Offline"
                : string.Equals(sensor.AgentStatus, "Error", StringComparison.OrdinalIgnoreCase)
                    ? "Error"
                    : string.Equals(sensor.AgentStatus, "Degraded", StringComparison.OrdinalIgnoreCase)
                        ? "Degraded"
                        : "Healthy";

        return new AgentDiagnostics
        {
            Status = status,
            AgentVersion = sensor?.AgentVersion,
            HostName = sensor?.HostName,
            SensorId = sensor?.SensorId,
            LastHeartbeatAtUtc = sensor?.LastHeartbeatAtUtc,
            HeartbeatAgeSeconds = HeartbeatAgeSeconds(sensor?.LastHeartbeatAtUtc, now),
            LastSuccessfulBackendContactAtUtc = sensor?.LastHeartbeatAtUtc,
            PendingQueueCount = sensor?.PendingQueueCount,
            QueueCapacity = sensor?.QueueCapacity,
            DeadLetterCount = null,
            LastDeliveryError = sensor?.LastError,
            LastDeliveryErrorAtUtc = sensor?.LastErrorAtUtc,
            DataRootStatus = "Not Available",
            DiskCapacityBytes = null,
            Message = sensor == null
                ? "No Windows Agent has registered a sensor."
                : sensor.StatusReason
        };
    }

    private static NpcapDiagnostics ReadNpcap(SensorResponse? sensor) => new()
    {
        Status = "Unknown",
        Installed = null,
        Version = null,
        DriverStatus = null,
        CaptureProviderAccessible = null,
        SelectedAdapter =
            sensor?.SelectedInterfaceName ?? sensor?.CaptureInterface,
        WinPcapCompatible = null,
        Message = sensor == null
            ? "No sensor is registered, so no packet-capture adapter is reported."
            : "Npcap installation and driver state are not reported by the current Agent heartbeat."
    };

    private async Task<NtopngDiagnostics> ReadNtopngAsync(
        CancellationToken cancellationToken)
    {
        var diagnostics = new NtopngDiagnostics
        {
            InterfaceId = null,
            Status = "Unknown"
        };

        TrafficSummaryDto? summary = null;
        try
        {
            summary = await _ntopngClient.GetTrafficSummaryAsync(cancellationToken);
            diagnostics.Reachable = true;
            diagnostics.Authenticated = true;
            diagnostics.Status = "Healthy";
            diagnostics.InterfaceId = summary.InterfaceId;
            diagnostics.InterfaceName = summary.InterfaceName;
            diagnostics.ActiveHosts = summary.ActiveHosts;
            diagnostics.ActiveFlows = summary.ActiveFlows;
            diagnostics.LastSuccessfulResponseAtUtc = summary.MeasuredAtUtc;
        }
        catch (NtopngException ex)
        {
            var health = await _ntopngClient.CheckHealthAsync(cancellationToken);
            diagnostics.Reachable = health.Reachable;
            diagnostics.Authenticated = health.Authenticated;
            diagnostics.InterfaceId = health.InterfaceId;
            diagnostics.InterfaceName = health.InterfaceName;
            diagnostics.Status = !health.Reachable
                ? "Offline"
                : health.Authenticated
                    ? "Degraded"
                    : "Degraded";
            diagnostics.Message = $"ntopng request failed ({ex.Kind}).";
        }
        catch (Exception ex)
        {
            diagnostics.Status = "Unknown";
            diagnostics.Message = $"ntopng request failed ({ex.GetType().Name}).";

            _logger.LogWarning(
                ex,
                "Developer diagnostics could not read ntopng status.");
        }

        if (summary != null)
        {
            try
            {
                var protocols = await _ntopngClient
                    .GetProtocolStatsAsync(cancellationToken);
                diagnostics.ActiveProtocols = protocols.Count;
            }
            catch (Exception ex)
            {
                _logger.LogWarning(
                    ex,
                    "Developer diagnostics could not read ntopng protocol counts.");
            }
        }

        return diagnostics;
    }

    private LegacySnortDiagnostics ReadLegacySnort()
    {
        var snapshot = _snortMonitor.GetSnapshot();
        var logFileConfigured =
            !string.IsNullOrWhiteSpace(_snortSettings.AlertFilePath);
        var healthy =
            snapshot.Enabled &&
            snapshot.WatcherActive &&
            snapshot.LogFileExists &&
            snapshot.State is "Starting" or "WatchingLogFile";

        var status = !snapshot.Enabled
            ? "Unknown"
            : snapshot.State == "Error"
                ? "Error"
                : snapshot.State == "WaitingForLogFile"
                    ? "Degraded"
                    : healthy
                        ? "Healthy"
                        : snapshot.WatcherActive
                            ? "Degraded"
                            : "Offline";

        return new LegacySnortDiagnostics
        {
            Status = status,
            Enabled = snapshot.Enabled,
            WatcherActive = snapshot.WatcherActive,
            IngestionState = snapshot.State,
            LogFileConfigured = logFileConfigured,
            LogFileName = logFileConfigured
                ? Path.GetFileName(_snortSettings.AlertFilePath)
                : null,
            LogFileExists = snapshot.LogFileExists,
            LastLegacyAlertAtUtc = snapshot.LastAlertAtUtc,
            LastPollAtUtc = snapshot.LastPollAtUtc,
            LastError = snapshot.LastError,
            LastErrorAtUtc = snapshot.LastErrorAtUtc,
            EngineState = "NotMonitored",
            EngineStateVerified = false,
            Message = snapshot.Enabled
                ? "This describes the legacy Snort log watcher, not a Suricata process."
                : "Legacy Snort log ingestion is disabled by configuration."
        };
    }

    private async Task<DateTimeOffset?> ReadLastSuricataAlertAsync(
        CancellationToken cancellationToken)
    {
        try
        {
            return await _dbContext.Alerts
                .AsNoTracking()
                .Where(x => x.Engine == "suricata")
                .OrderByDescending(x => x.OccurredAt)
                .Select(x => (DateTimeOffset?)x.OccurredAt)
                .FirstOrDefaultAsync(cancellationToken);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(
                ex,
                "Developer diagnostics could not read the latest Suricata alert timestamp.");

            return null;
        }
    }

    private static string MapIdsStatus(string status) => status switch
    {
        "Running" => "Healthy",
        "Degraded" or "Error" => "Degraded",
        "Offline" => "Offline",
        _ => "Unknown"
    };

    private static long? HeartbeatAgeSeconds(
        DateTimeOffset? heartbeatAtUtc,
        DateTimeOffset now)
    {
        if (!heartbeatAtUtc.HasValue) return null;
        return Math.Max(0, (long)(now - heartbeatAtUtc.Value).TotalSeconds);
    }

    private static DateTimeOffset? GetProcessStartTime()
    {
        try
        {
            using var process = Process.GetCurrentProcess();
            return new DateTimeOffset(process.StartTime.ToUniversalTime());
        }
        catch (Exception)
        {
            return null;
        }
    }

    private static string? GetActiveNetworkInterface()
    {
        try
        {
            return NetworkInterface.GetAllNetworkInterfaces()
                .Where(x =>
                    x.OperationalStatus == OperationalStatus.Up &&
                    x.NetworkInterfaceType != NetworkInterfaceType.Loopback)
                .OrderByDescending(x =>
                    x.NetworkInterfaceType == NetworkInterfaceType.Ethernet)
                .Select(x => x.Name)
                .FirstOrDefault();
        }
        catch (Exception)
        {
            return null;
        }
    }
}
