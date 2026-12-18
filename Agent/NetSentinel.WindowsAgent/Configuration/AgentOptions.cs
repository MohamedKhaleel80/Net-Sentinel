namespace NetSentinel.WindowsAgent.Configuration;

public sealed class AgentOptions
{
    public string SensorId { get; set; } = string.Empty;

    public string Name { get; set; } = string.Empty;

    /// <summary>
    /// HostMonitoring or NetworkWide. The Agent must not claim NetworkWide
    /// unless the capture source was deliberately configured as such.
    /// </summary>
    public string MonitoringMode { get; set; } = "HostMonitoring";

    /// <summary>
    /// Single authoritative root for all persistent Agent data: queue,
    /// checkpoint, logs, PID, EVE output, interface state, and protected key.
    /// Relative paths below are resolved against this directory, never against
    /// the executable directory or current working directory.
    /// </summary>
    public string DataRoot { get; set; } =
        "%ProgramData%\\NetSentinel";

    public string StateDirectory { get; set; } = "Agent";

    public string PreferredInterfaceId { get; set; } = string.Empty;

    public int HeartbeatIntervalSeconds { get; set; } = 15;

    public int InterfaceRefreshSeconds { get; set; } = 60;

    public int EnginePollIntervalSeconds { get; set; } = 2;

    public int EvePollIntervalMilliseconds { get; set; } = 500;

    public SuricataOptions Suricata { get; set; } = new();

    public BackendOptions Backend { get; set; } = new();

    public QueueOptions Queue { get; set; } = new();

    public LoggingOptions Logging { get; set; } = new();

    public CaptureAgentOptions Capture { get; set; } = new();

    public OfflineAnalysisOptions OfflineAnalysis { get; set; } = new();
}

public sealed class SuricataOptions
{
    public string ExecutablePath { get; set; } =
        "C:\\Program Files\\Suricata\\suricata.exe";

    public string ConfigPath { get; set; } =
        "Suricata\\suricata.yaml";

    public string RulesDirectory { get; set; } =
        "Suricata\\rules";

    public string LogDirectory { get; set; } =
        "Suricata\\logs";

    public string EveJsonPath { get; set; } =
        "Suricata\\logs\\eve.json";

    public string PidFilePath { get; set; } =
        "Suricata\\suricata.pid";

    public bool StartFromBeginningOnFirstRun { get; set; }

    public int ValidationTimeoutSeconds { get; set; } = 90;

    public int StopGraceSeconds { get; set; } = 10;

    public int BaseRestartBackoffSeconds { get; set; } = 5;

    public int MaxRestartBackoffSeconds { get; set; } = 120;

    public int InvalidConfigurationRetrySeconds { get; set; } = 300;
}

public sealed class BackendOptions
{
    public string BaseUrl { get; set; } = "https://localhost:7264";

    /// <summary>
    /// Optional inline key. Prefer the environment variable
    /// NETSENTINEL_IDS_API_KEY or the DPAPI-protected file.
    /// </summary>
    public string ApiKey { get; set; } = string.Empty;

    public string ApiKeyProtectedFile { get; set; } =
        "Agent\\ids-api-key.bin";

    /// <summary>
    /// LocalMachine or CurrentUser. LocalMachine is required for a Windows
    /// Service running as LocalSystem and is created by the installer.
    /// </summary>
    public string ApiKeyProtectionScope { get; set; } = "LocalMachine";

    /// <summary>
    /// HTTP is accepted only for an explicit loopback development backend.
    /// TLS certificate validation is never disabled.
    /// </summary>
    public bool AllowHttpOnLoopback { get; set; }

    public int RequestTimeoutSeconds { get; set; } = 20;

    public int ConnectTimeoutSeconds { get; set; } = 10;

    public int BatchSize { get; set; } = 100;

    public int BaseRetryDelaySeconds { get; set; } = 3;

    public int MaxRetryDelaySeconds { get; set; } = 300;
}

public sealed class QueueOptions
{
    public string Path { get; set; } =
        "Agent\\outbox.db";

    public int MaxPendingEvents { get; set; } = 100_000;

    public long MaxDatabaseBytes { get; set; } = 512L * 1024 * 1024;

    public int DeliveredRetentionHours { get; set; } = 24;

    public int DeadLetterRetentionDays { get; set; } = 30;

    public int CleanupIntervalMinutes { get; set; } = 60;
}

public sealed class LoggingOptions
{
    public string FilePath { get; set; } =
        "Agent\\logs\\agent.log";

    public long MaxFileSizeBytes { get; set; } = 10 * 1024 * 1024;

    public int RetainedFiles { get; set; } = 7;

    public string MinimumLevel { get; set; } = "Information";
}

public sealed class CaptureAgentOptions
{
    public bool Enabled { get; set; } = true;

    public string Directory { get; set; } = "Captures";

    public int PollIntervalSeconds { get; set; } = 3;

    public int ProgressIntervalSeconds { get; set; } = 3;

    public int Snaplen { get; set; } = 262_144;

    public bool Promiscuous { get; set; } = true;

    public int ReadTimeoutMilliseconds { get; set; } = 500;

    public int RetentionHours { get; set; } = 24;
}

public sealed class OfflineAnalysisOptions
{
    public bool Enabled { get; set; } = true;

    public string WorkDirectory { get; set; } = "AnalysisWork";

    public int PollIntervalSeconds { get; set; } = 5;

    public int TimeoutSeconds { get; set; } = 300;

    public long MaxEveBytes { get; set; } = 256L * 1024 * 1024;

    public int MaxFindings { get; set; } = 500;

    public int RetentionHours { get; set; } = 24;
}
