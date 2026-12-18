using NetSentinel.WindowsAgent.Configuration;
using NetSentinel.WindowsAgent.Events;
using NetSentinel.WindowsAgent.Network;
using NetSentinel.WindowsAgent.Queue;

namespace NetSentinel.WindowsAgent.Health;

public sealed class AgentInterfaceDto
{
    public string Id { get; set; } = string.Empty;

    public string Name { get; set; } = string.Empty;

    public string? Description { get; set; }

    public string? MacAddress { get; set; }

    public string? InterfaceType { get; set; }

    public string? Status { get; set; }

    public long? SpeedBitsPerSecond { get; set; }

    public List<string> IPv4Addresses { get; set; } = new();

    public List<string> IPv6Addresses { get; set; } = new();

    public bool IsUp { get; set; }

    public bool SupportsCapture { get; set; }
}

public sealed class AgentHeartbeat
{
    public string SensorId { get; set; } = string.Empty;

    public string? Name { get; set; }

    public string? HostName { get; set; }

    public string? AgentVersion { get; set; }

    public string? Engine { get; set; }

    public string? EngineVersion { get; set; }

    public string Status { get; set; } = "Unknown";

    public string? AgentStatus { get; set; }

    public string? CaptureStatus { get; set; }

    public string? MonitoringMode { get; set; }

    public string? SelectedInterfaceId { get; set; }

    public string? SelectedInterfaceName { get; set; }

    public string? SelectedInterfaceDescription { get; set; }

    public string? CaptureInterface { get; set; }

    public long PendingQueueCount { get; set; }

    public long QueueCapacity { get; set; }

    public long DeliveredEventCount { get; set; }

    public DateTimeOffset? CaptureStartedAtUtc { get; set; }

    public DateTimeOffset? LastEventAtUtc { get; set; }

    public DateTimeOffset? LastCaptureEvidenceAtUtc { get; set; }

    public string? RulesetVersion { get; set; }

    public string? LastError { get; set; }

    public DateTimeOffset? LastErrorAtUtc { get; set; }

    public int? EventsPerMinute { get; set; }

    public long? PacketsCaptured { get; set; }

    public long? CaptureDrops { get; set; }

    public List<AgentInterfaceDto> Interfaces { get; set; } = new();
}

public sealed record EngineSnapshot(
    string Status,
    string? Version,
    int? ProcessId,
    DateTimeOffset? StartedAtUtc,
    string? InterfaceId,
    string? InterfaceName,
    bool ConfigurationValid,
    string? LastError,
    DateTimeOffset? LastErrorAtUtc,
    int RestartCount)
{
    public static EngineSnapshot Initial { get; } = new(
        "Starting",
        null,
        null,
        null,
        null,
        null,
        true,
        null,
        null,
        0);
}

/// <summary>
/// Thread-safe state shared by engine supervision, EVE ingestion, delivery and
/// heartbeat. Status is derived from observed evidence; it is never upgraded
/// to "Running" merely because a process exists.
/// </summary>
public sealed class AgentState
{
    private readonly object _gate = new();
    private readonly DateTimeOffset _agentStartedAtUtc = DateTimeOffset.UtcNow;
    private readonly Queue<DateTimeOffset> _recentEventTimes = new();

    private EngineSnapshot _engine = EngineSnapshot.Initial;
    private NetworkInterfaceSnapshot? _interface;
    private QueueStats _queue = new(0, 0, 0, 0, 0, null);
    private DateTimeOffset? _lastEventAtUtc;
    private DateTimeOffset? _lastCaptureEvidenceAtUtc;
    private long? _packetsCaptured;
    private long? _captureDrops;
    private string? _rulesetVersion;
    private string? _lastError;
    private DateTimeOffset? _lastErrorAtUtc;
    private bool _backendConnected;
    private string? _backendError;
    private DateTimeOffset? _lastBackendSuccessAtUtc;
    private long _deliveredEventCount;

    public EngineSnapshot Engine
    {
        get
        {
            lock (_gate)
            {
                return _engine;
            }
        }
    }

    public NetworkInterfaceSnapshot? Interface
    {
        get
        {
            lock (_gate)
            {
                return _interface;
            }
        }
    }

    public QueueStats Queue
    {
        get
        {
            lock (_gate)
            {
                return _queue;
            }
        }
    }

    public bool BackendConnected
    {
        get
        {
            lock (_gate)
            {
                return _backendConnected;
            }
        }
    }

    public string? BackendError
    {
        get
        {
            lock (_gate)
            {
                return _backendError;
            }
        }
    }

    public void SetEngine(EngineSnapshot snapshot)
    {
        lock (_gate)
        {
            _engine = snapshot;
        }
    }

    public void SetInterface(NetworkInterfaceSnapshot? snapshot)
    {
        lock (_gate)
        {
            _interface = snapshot;
        }
    }

    public void UpdateQueue(QueueStats stats)
    {
        lock (_gate)
        {
            _queue = stats;
        }
    }

    public void SetRulesetVersion(string? version)
    {
        lock (_gate)
        {
            _rulesetVersion = version;
        }
    }

    public void SetBackendState(
        bool connected,
        string? error = null)
    {
        lock (_gate)
        {
            _backendConnected = connected;
            _backendError = error;

            if (connected)
            {
                _lastBackendSuccessAtUtc = DateTimeOffset.UtcNow;
            }
        }
    }

    public void RecordDelivered(int count)
    {
        if (count <= 0)
        {
            return;
        }

        lock (_gate)
        {
            _deliveredEventCount += count;
        }
    }

    public void RecordEvent(EveEvent evt)
    {
        var now = DateTimeOffset.UtcNow;

        lock (_gate)
        {
            if (EventIdentity.TryParseTimestamp(
                evt.Timestamp,
                out var eventTimestamp))
            {
                if (_lastEventAtUtc == null ||
                    eventTimestamp > _lastEventAtUtc)
                {
                    _lastEventAtUtc = eventTimestamp;
                }
            }
            else
            {
                _lastEventAtUtc ??= now;
            }

            _recentEventTimes.Enqueue(now);

            while (_recentEventTimes.Count > 0 &&
                   now - _recentEventTimes.Peek() > TimeSpan.FromMinutes(1))
            {
                _recentEventTimes.Dequeue();
            }

            if (evt.EventType != "stats")
            {
                _lastCaptureEvidenceAtUtc = now;
            }
            else if (evt.KernelPackets is > 0 &&
                     (_packetsCaptured == null ||
                      evt.KernelPackets > _packetsCaptured))
            {
                _lastCaptureEvidenceAtUtc = now;
            }

            if (evt.KernelPackets.HasValue)
            {
                _packetsCaptured = evt.KernelPackets;
            }

            if (evt.KernelDrops.HasValue)
            {
                _captureDrops = evt.KernelDrops;
            }
        }
    }

    public void ReportError(string source, string message)
    {
        if (string.IsNullOrWhiteSpace(message))
        {
            return;
        }

        lock (_gate)
        {
            _lastError = $"{source}: {message}";
            _lastErrorAtUtc = DateTimeOffset.UtcNow;
        }
    }

    public void ClearError(string source)
    {
        lock (_gate)
        {
            if (_lastError != null &&
                _lastError.StartsWith(
                    source + ":",
                    StringComparison.OrdinalIgnoreCase))
            {
                _lastError = null;
                _lastErrorAtUtc = null;
            }
        }
    }

    public string GetEffectiveStatus(DateTimeOffset now)
    {
        lock (_gate)
        {
            if (!string.Equals(
                _engine.Status,
                "Running",
                StringComparison.OrdinalIgnoreCase))
            {
                return _engine.Status;
            }

            if (_lastCaptureEvidenceAtUtc == null)
            {
                return "Degraded";
            }

            return now - _lastCaptureEvidenceAtUtc.Value >
                   TimeSpan.FromSeconds(90)
                ? "Degraded"
                : "Running";
        }
    }

    public string GetCaptureStatus(DateTimeOffset now)
    {
        lock (_gate)
        {
            if (!string.Equals(
                _engine.Status,
                "Running",
                StringComparison.OrdinalIgnoreCase))
            {
                return _engine.Status == "Starting"
                    ? "Starting"
                    : "Stopped";
            }

            if (_lastCaptureEvidenceAtUtc == null)
            {
                return "NoCaptureEvidence";
            }

            return now - _lastCaptureEvidenceAtUtc.Value >
                   TimeSpan.FromSeconds(90)
                ? "Stale"
                : "Capturing";
        }
    }

    public AgentHeartbeat BuildHeartbeat(
        AgentOptions options,
        IReadOnlyList<NetworkInterfaceSnapshot> interfaces,
        QueueStats queueStats)
    {
        var now = DateTimeOffset.UtcNow;

        lock (_gate)
        {
            var status = GetEffectiveStatus(now);
            var captureStatus = GetCaptureStatus(now);

            return new AgentHeartbeat
            {
                SensorId = options.SensorId,
                Name = string.IsNullOrWhiteSpace(options.Name)
                    ? Environment.MachineName
                    : options.Name,
                HostName = Environment.MachineName,
                AgentVersion = typeof(AgentState).Assembly
                    .GetName()
                    .Version?
                    .ToString(),
                Engine = "suricata",
                EngineVersion = _engine.Version,
                Status = status,
                AgentStatus = "Running",
                CaptureStatus = captureStatus,
                MonitoringMode = options.MonitoringMode,
                SelectedInterfaceId = _interface?.NpcapDeviceName,
                SelectedInterfaceName = _interface?.Name,
                SelectedInterfaceDescription = _interface?.Description,
                CaptureInterface = _interface?.NpcapDeviceName,
                PendingQueueCount = queueStats.Pending,
                QueueCapacity = queueStats.Capacity,
                DeliveredEventCount = _deliveredEventCount,
                CaptureStartedAtUtc = _engine.StartedAtUtc,
                LastEventAtUtc = _lastEventAtUtc,
                LastCaptureEvidenceAtUtc = _lastCaptureEvidenceAtUtc,
                RulesetVersion = _rulesetVersion,
                LastError = _lastError ?? _engine.LastError,
                LastErrorAtUtc = _lastErrorAtUtc ?? _engine.LastErrorAtUtc,
                EventsPerMinute = _recentEventTimes.Count,
                PacketsCaptured = _packetsCaptured,
                CaptureDrops = _captureDrops,
                Interfaces = interfaces
                    .Select(MapInterface)
                    .ToList()
            };
        }
    }

    private static AgentInterfaceDto MapInterface(
        NetworkInterfaceSnapshot snapshot) =>
        new()
        {
            Id = snapshot.NpcapDeviceName,
            Name = snapshot.Name,
            Description = snapshot.Description,
            MacAddress = snapshot.MacAddress,
            InterfaceType = snapshot.InterfaceType,
            Status = snapshot.Status,
            SpeedBitsPerSecond = snapshot.SpeedBitsPerSecond,
            IPv4Addresses = snapshot.IPv4Addresses.ToList(),
            IPv6Addresses = snapshot.IPv6Addresses.ToList(),
            IsUp = snapshot.IsUp,
            SupportsCapture = snapshot.SupportsCapture
        };
}
