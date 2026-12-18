using NetSentinel.API.DTOs.Ids;

namespace NetSentinel.API.DTOs.Developer;

/// <summary>
/// Read-only, sanitized developer diagnostics. Sections report Unknown or
/// Not Available when the backend has no trustworthy source for a value.
/// Secrets, tokens, connection strings, and raw logs are never returned.
/// </summary>
public sealed class DeveloperDiagnosticsResponse
{
    public DateTimeOffset CheckedAtUtc { get; set; }

    public BackendDiagnostics Backend { get; set; } = new();

    public DatabaseDiagnostics Database { get; set; } = new();

    public IdsDiagnostics Ids { get; set; } = new();

    public AgentDiagnostics Agent { get; set; } = new();

    public NpcapDiagnostics Npcap { get; set; } = new();

    public NtopngDiagnostics Ntopng { get; set; } = new();

    public LegacySnortDiagnostics LegacySnort { get; set; } = new();

    public SignalRDiagnostics SignalR { get; set; } = new();

    public RuntimeDiagnostics Runtime { get; set; } = new();
}

public sealed class BackendDiagnostics
{
    public string Status { get; set; } = "Unknown";

    public string Version { get; set; } = "Unknown";

    public string Environment { get; set; } = "Unknown";

    public DateTimeOffset? StartedAtUtc { get; set; }

    public long? UptimeSeconds { get; set; }

    public bool? DatabaseConnected { get; set; }

    public string DatabaseMigrationState { get; set; } = "Unknown";

    public string AlertServiceStatus { get; set; } = "Unknown";

    public bool? SignalRAvailable { get; set; }

    public string SignalRNote { get; set; } =
        "Server hub mapping does not prove that a mobile SignalR connection is active.";

    public bool FcmConfigured { get; set; }

    public DateTimeOffset? LastSuccessfulHealthCheckUtc { get; set; }

    public string? Message { get; set; }
}

public sealed class DatabaseDiagnostics
{
    public string Status { get; set; } = "Unknown";

    public string Provider { get; set; } = "Unknown";

    public bool? Connected { get; set; }

    public string MigrationState { get; set; } = "Unknown";

    public int? PendingMigrationCount { get; set; }

    public int? AppliedMigrationCount { get; set; }

    public DateTimeOffset? CheckedAtUtc { get; set; }

    public string? ErrorType { get; set; }

    public string? Message { get; set; }
}

public sealed class IdsDiagnostics
{
    public string Status { get; set; } = "Unknown";

    public string Engine { get; set; } = "suricata";

    public string? EngineVersion { get; set; }

    public string? ProcessStatus { get; set; }

    public string? CaptureStatus { get; set; }

    public string? SelectedInterfaceName { get; set; }

    public string? CaptureInterface { get; set; }

    public long? PacketsCaptured { get; set; }

    public long? CaptureDrops { get; set; }

    public DateTimeOffset? LastAlertAtUtc { get; set; }

    public string? RulesetVersion { get; set; }

    public string? ActiveRuleset { get; set; }

    public DateTimeOffset? LastRuleValidationAtUtc { get; set; }

    public string? LastEngineError { get; set; }

    public DateTimeOffset? LastEngineErrorAtUtc { get; set; }

    public DateTimeOffset? LastHeartbeatAtUtc { get; set; }

    public long? HeartbeatAgeSeconds { get; set; }

    public string? Message { get; set; }

    public List<SensorResponse> Sensors { get; set; } = new();
}

public sealed class AgentDiagnostics
{
    public string Status { get; set; } = "Unknown";

    public string? AgentVersion { get; set; }

    public string? HostName { get; set; }

    public string? SensorId { get; set; }

    public DateTimeOffset? LastHeartbeatAtUtc { get; set; }

    public long? HeartbeatAgeSeconds { get; set; }

    public DateTimeOffset? LastSuccessfulBackendContactAtUtc { get; set; }

    public long? PendingQueueCount { get; set; }

    public long? QueueCapacity { get; set; }

    public long? DeadLetterCount { get; set; }

    public string? LastDeliveryError { get; set; }

    public DateTimeOffset? LastDeliveryErrorAtUtc { get; set; }

    public string DataRootStatus { get; set; } = "Not Available";

    public long? DiskCapacityBytes { get; set; }

    public string? Message { get; set; }
}

public sealed class NpcapDiagnostics
{
    public string Status { get; set; } = "Unknown";

    public bool? Installed { get; set; }

    public string? Version { get; set; }

    public string? DriverStatus { get; set; }

    public bool? CaptureProviderAccessible { get; set; }

    public string? SelectedAdapter { get; set; }

    public bool? WinPcapCompatible { get; set; }

    public string Message { get; set; } =
        "Npcap installation and driver state are not reported by the current Agent heartbeat.";
}

public sealed class NtopngDiagnostics
{
    public string Status { get; set; } = "Unknown";

    public bool? Reachable { get; set; }

    public bool? Authenticated { get; set; }

    public int? InterfaceId { get; set; }

    public string? InterfaceName { get; set; }

    public long? ActiveHosts { get; set; }

    public long? ActiveFlows { get; set; }

    public int? ActiveProtocols { get; set; }

    public DateTimeOffset? LastSuccessfulResponseAtUtc { get; set; }

    public string? Message { get; set; }
}

public sealed class LegacySnortDiagnostics
{
    public string Status { get; set; } = "Unknown";

    public bool Enabled { get; set; }

    public bool WatcherActive { get; set; }

    public string IngestionState { get; set; } = "Unknown";

    public bool LogFileConfigured { get; set; }

    public string? LogFileName { get; set; }

    public bool LogFileExists { get; set; }

    public DateTimeOffset? LastLegacyAlertAtUtc { get; set; }

    public DateTimeOffset? LastPollAtUtc { get; set; }

    public string? LastError { get; set; }

    public DateTimeOffset? LastErrorAtUtc { get; set; }

    public string EngineState { get; set; } = "NotMonitored";

    public bool EngineStateVerified { get; set; }

    public string MigrationState { get; set; } =
        "Legacy Snort ingestion and Suricata IDS are separate pipelines.";

    public string? Message { get; set; }
}

public sealed class SignalRDiagnostics
{
    public string Status { get; set; } = "Unknown";

    public bool? ServerAvailable { get; set; }

    public string HubPath { get; set; } = "/hubs/alerts";

    public string ClientConnectionState { get; set; } = "Reported by mobile client";

    public string Message { get; set; } =
        "The backend hub cannot verify a specific mobile client connection; the app shows its local connection state.";
}

public sealed class RuntimeDiagnostics
{
    public string Status { get; set; } = "Unknown";

    public string? HostName { get; set; }

    public string? OperatingSystem { get; set; }

    public string? RuntimeVersion { get; set; }

    public string? ProcessArchitecture { get; set; }

    public int? ProcessorCount { get; set; }

    public string? BackendVersion { get; set; }

    public string? AgentVersion { get; set; }

    public string? SuricataVersion { get; set; }

    public string? ActiveNetworkInterface { get; set; }

    public string DataRootStatus { get; set; } = "Not Available";

    public long? DiskCapacityBytes { get; set; }

    public DateTimeOffset? LastRestartAtUtc { get; set; }

    public string? LastError { get; set; }

    public string? ServiceHealth { get; set; }
}
