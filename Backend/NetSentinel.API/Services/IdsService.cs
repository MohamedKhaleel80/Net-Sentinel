using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using NetSentinel.API.Data;
using NetSentinel.API.DTOs.Alerts;
using NetSentinel.API.DTOs.Ids;
using NetSentinel.API.Models.Entities;
using NetSentinel.API.Models.Enums;
using NetSentinel.API.Models.Settings;
using NetSentinel.API.Services.Interfaces;

namespace NetSentinel.API.Services;

public sealed class IdsValidationException : Exception
{
    public IdsValidationException(string message)
        : base(message)
    {
    }
}

/// <summary>
/// Normalizes and persists authenticated IDS events into the existing Alert
/// table. A separate alert system is deliberately not introduced.
/// </summary>
public class IdsService : IIdsService
{
    private static readonly HashSet<string> AllowedStatuses =
        new(StringComparer.OrdinalIgnoreCase)
        {
            "Running",
            "Stopped",
            "Starting",
            "Stopping",
            "Degraded",
            "Error",
            "Unknown"
        };

    private static readonly HashSet<string> AllowedMonitoringModes =
        new(StringComparer.OrdinalIgnoreCase)
        {
            "HostMonitoring",
            "NetworkWide"
        };

    private readonly NetSentinelDbContext _dbContext;
    private readonly IAlertNotificationService _notificationService;
    private readonly IAuditLogService _auditLogService;
    private readonly IdsSettings _settings;
    private readonly ILogger<IdsService> _logger;

    public IdsService(
        NetSentinelDbContext dbContext,
        IAlertNotificationService notificationService,
        IAuditLogService auditLogService,
        IOptions<IdsSettings> settings,
        ILogger<IdsService> logger)
    {
        _dbContext = dbContext;
        _notificationService = notificationService;
        _auditLogService = auditLogService;
        _settings = settings.Value;
        _logger = logger;
    }

    public async Task<IdsIngestionResponse> IngestAsync(
        IdsEventBatchRequest request,
        CancellationToken cancellationToken = default)
    {
        if (request == null)
        {
            throw new IdsValidationException(
                "The event batch is required.");
        }

        if (!IsValidSensorId(request.SensorId))
        {
            throw new IdsValidationException(
                "sensorId must be 1-100 characters using letters, digits, '.', '_' or '-'.");
        }

        if (request.Events == null ||
            request.Events.Count == 0)
        {
            throw new IdsValidationException(
                "At least one event is required.");
        }

        if (request.Events.Count > _settings.MaxBatchSize)
        {
            throw new IdsValidationException(
                $"A batch may contain at most {_settings.MaxBatchSize} events.");
        }

        var now = DateTimeOffset.UtcNow;
        var engine = NormalizeEngine(request.Engine);
        var sensor = await GetOrCreateSensorAsync(
            request.SensorId,
            request.Engine,
            request.EngineVersion,
            request.AgentVersion,
            cancellationToken);

        var response = new IdsIngestionResponse
        {
            ReceivedAtUtc = now
        };

        var validEventCount = 0;
        var alertCandidates = new List<Alert>();
        var candidateFingerprints = new List<string>();
        var lastEventAt = sensor.LastEventAtUtc;

        for (var index = 0; index < request.Events.Count; index++)
        {
            var dto = request.Events[index];

            var rejection = TryNormalize(
                dto,
                request.SensorId,
                engine,
                request.EngineVersion,
                now,
                out var alert,
                out var fingerprint,
                out var eventTimestamp);

            if (rejection != null)
            {
                response.Rejected.Add(new IdsRejectedEvent
                {
                    Index = index,
                    EventId = dto?.EventId,
                    Reason = rejection,
                    Permanent = true
                });

                continue;
            }

            validEventCount++;

            if (lastEventAt == null ||
                eventTimestamp > lastEventAt)
            {
                lastEventAt = eventTimestamp;
            }

            if (alert == null)
            {
                // Valid non-alert EVE event (flow, dns, http, tls, stats...).
                // It contributes to sensor liveness but is not an alert and is
                // not persisted as one.
                response.Accepted++;
                response.Ignored++;
                continue;
            }

            alertCandidates.Add(alert);
            candidateFingerprints.Add(fingerprint!);
        }

        var duplicateFingerprints = new HashSet<string>(
            StringComparer.Ordinal);

        if (candidateFingerprints.Count > 0)
        {
            var existing = await _dbContext.Alerts
                .AsNoTracking()
                .Where(x =>
                    x.EventFingerprint != null &&
                    candidateFingerprints.Contains(x.EventFingerprint))
                .Select(x => x.EventFingerprint!)
                .ToListAsync(cancellationToken);

            duplicateFingerprints.UnionWith(existing);
        }

        var newAlerts = new List<Alert>();

        foreach (var candidate in alertCandidates)
        {
            if (duplicateFingerprints.Contains(candidate.EventFingerprint!))
            {
                response.Accepted++;
                response.Duplicates++;
                continue;
            }

            duplicateFingerprints.Add(candidate.EventFingerprint!);
            newAlerts.Add(candidate);
        }

        if (newAlerts.Count > 0)
        {
            await MatchDevicesAsync(newAlerts, now, cancellationToken);
            var persisted = await PersistAlertsAsync(
                newAlerts,
                response,
                cancellationToken);

            response.Accepted += persisted.Count;
            response.AlertsStored = persisted.Count;

            foreach (var alert in persisted)
            {
                alert.Sensor = sensor;
                await NotifySafelyAsync(alert);
            }
        }

        sensor.EventsReceivedCount += validEventCount;
        sensor.AlertsReceivedCount += response.AlertsStored;
        sensor.LastEventAtUtc = lastEventAt;
        sensor.UpdatedAt = now;

        try
        {
            await _dbContext.SaveChangesAsync(cancellationToken);
        }
        catch (Exception ex)
        {
            // Event persistence already committed. Failing the whole request
            // here would cause the Agent to redeliver events that are stored.
            _logger.LogWarning(
                ex,
                "IDS sensor counters could not be updated for sensor {SensorId}.",
                sensor.SensorId);
        }

        _logger.LogInformation(
            "IDS batch for sensor {SensorId}: accepted={Accepted}, stored={Stored}, duplicates={Duplicates}, ignored={Ignored}, rejected={Rejected}.",
            sensor.SensorId,
            response.Accepted,
            response.AlertsStored,
            response.Duplicates,
            response.Ignored,
            response.Rejected.Count);

        return response;
    }

    public async Task<IdsHeartbeatResponse> HeartbeatAsync(
        IdsHeartbeatRequest request,
        CancellationToken cancellationToken = default)
    {
        if (request == null ||
            !IsValidSensorId(request.SensorId))
        {
            throw new IdsValidationException(
                "A valid sensorId is required.");
        }

        var now = DateTimeOffset.UtcNow;
        var sensor = await GetOrCreateSensorAsync(
            request.SensorId,
            request.Engine,
            request.EngineVersion,
            request.AgentVersion,
            cancellationToken);

        sensor.Name = Truncate(
            string.IsNullOrWhiteSpace(request.Name)
                ? request.SensorId
                : request.Name,
            150)!;
        sensor.HostName = Truncate(request.HostName, 255);
        sensor.AgentVersion = Truncate(request.AgentVersion, 50);
        sensor.Engine = NormalizeEngine(request.Engine);
        sensor.EngineVersion = Truncate(request.EngineVersion, 50);

        sensor.Status = AllowedStatuses.Contains(request.Status)
            ? NormalizeStatus(request.Status)
            : "Unknown";

        sensor.AgentStatus = Truncate(request.AgentStatus, 30);
        sensor.CaptureStatus = Truncate(request.CaptureStatus, 30);

        sensor.MonitoringMode =
            AllowedMonitoringModes.Contains(
                request.MonitoringMode ?? string.Empty)
                ? NormalizeMode(request.MonitoringMode!)
                : "HostMonitoring";

        sensor.SelectedInterfaceId =
            Truncate(request.SelectedInterfaceId, 300);
        sensor.SelectedInterfaceName =
            Truncate(request.SelectedInterfaceName, 255);
        sensor.SelectedInterfaceDescription =
            Truncate(request.SelectedInterfaceDescription, 500);
        sensor.CaptureInterface =
            Truncate(request.CaptureInterface, 300);

        sensor.PendingQueueCount =
            Math.Max(0, request.PendingQueueCount);
        sensor.QueueCapacity =
            Math.Max(0, request.QueueCapacity);
        sensor.DeliveredEventCount =
            Math.Max(0, request.DeliveredEventCount);
        sensor.CaptureStartedAtUtc =
            NormalizeTimestamp(request.CaptureStartedAtUtc);
        sensor.LastEventAtUtc =
            NormalizeTimestamp(request.LastEventAtUtc)
            ?? sensor.LastEventAtUtc;
        sensor.LastCaptureEvidenceAtUtc =
            NormalizeTimestamp(request.LastCaptureEvidenceAtUtc);
        sensor.RulesetVersion =
            Truncate(request.RulesetVersion, 100);
        sensor.LastError =
            Truncate(request.LastError, 1000);
        sensor.LastErrorAtUtc =
            NormalizeTimestamp(request.LastErrorAtUtc);
        sensor.EventsPerMinute =
            request.EventsPerMinute is > 0
                ? request.EventsPerMinute
                : 0;
        sensor.PacketsCaptured =
            request.PacketsCaptured is >= 0
                ? request.PacketsCaptured
                : null;
        sensor.CaptureDrops =
            request.CaptureDrops is >= 0
                ? request.CaptureDrops
                : null;

        sensor.InterfacesJson =
            SerializeInterfaces(request.Interfaces);

        sensor.LastHeartbeatAtUtc = now;
        sensor.UpdatedAt = now;

        await _dbContext.SaveChangesAsync(cancellationToken);

        return new IdsHeartbeatResponse
        {
            ServerTimeUtc = now,
            RemoteControlEnabled =
                _settings.AllowRemoteInterfaceSelection,
            DesiredInterfaceId =
                _settings.AllowRemoteInterfaceSelection
                    ? sensor.DesiredInterfaceId
                    : null,
            Message = _settings.AllowRemoteInterfaceSelection
                ? "Remote interface selection is enabled. The Agent validates the identifier against its own interface list."
                : "Remote interface selection is disabled by backend configuration."
        };
    }

    public async Task<IReadOnlyList<SensorResponse>> GetSensorsAsync(
        CancellationToken cancellationToken = default)
    {
        var sensors = await _dbContext.Sensors
            .AsNoTracking()
            .OrderBy(x => x.Name)
            .ToListAsync(cancellationToken);

        return sensors
            .Select(sensor => MapSensor(sensor))
            .ToList();
    }

    public async Task<IdsStatusResponse> GetStatusAsync(
        CancellationToken cancellationToken = default)
    {
        var now = DateTimeOffset.UtcNow;
        var sensors = await _dbContext.Sensors
            .AsNoTracking()
            .OrderBy(x => x.Name)
            .ToListAsync(cancellationToken);

        var mapped = sensors
            .Select(sensor => MapSensor(sensor, now))
            .ToList();

        var online = mapped
            .Where(x => x.IsOnline)
            .ToList();

        var active = online.FirstOrDefault();

        var alertsLast24Hours = await _dbContext.Alerts
            .AsNoTracking()
            .CountAsync(
                x => x.OccurredAt >= now.AddHours(-24),
                cancellationToken);

        var overallStatus = "Unknown";

        if (mapped.Count > 0)
        {
            if (online.Count == 0)
            {
                overallStatus = "Offline";
            }
            else if (online.Any(x =>
                x.Status.Equals("Running", StringComparison.OrdinalIgnoreCase)))
            {
                overallStatus = "Running";
            }
            else if (online.Any(x =>
                x.Status.Equals("Degraded", StringComparison.OrdinalIgnoreCase) ||
                x.Status.Equals("Error", StringComparison.OrdinalIgnoreCase)))
            {
                overallStatus = "Degraded";
            }
            else
            {
                overallStatus = "Unknown";
            }
        }

        var message = mapped.Count == 0
            ? "No IDS sensor has registered. Start NetSentinel.WindowsAgent and verify its backend credentials."
            : online.Count == 0
                ? "No sensor has sent a heartbeat inside the configured timeout. Reported engine state is not treated as current."
                : "Sensor status reflects the last Agent-reported engine state and heartbeat freshness.";

        return new IdsStatusResponse
        {
            IngestionConfigured =
                !string.IsNullOrWhiteSpace(_settings.ApiKey),
            AnySensorOnline = online.Count > 0,
            OverallStatus = overallStatus,
            MonitoringMode = active?.MonitoringMode ?? "None",
            ActiveSensorId = active?.SensorId,
            LastEventAtUtc = mapped
                .Where(x => x.LastEventAtUtc.HasValue)
                .Select(x => x.LastEventAtUtc)
                .Max(),
            AlertsLast24Hours = alertsLast24Hours,
            SensorCount = mapped.Count,
            OnlineSensorCount = online.Count,
            Sensors = mapped,
            Message = message,
            CheckedAtUtc = now
        };
    }

    public async Task<SensorResponse?> SetDesiredInterfaceAsync(
        string sensorId,
        IdsInterfaceSelectionRequest request,
        int? userId,
        string? ipAddress,
        CancellationToken cancellationToken = default)
    {
        if (!IsValidSensorId(sensorId))
        {
            throw new IdsValidationException(
                "A valid sensorId is required.");
        }

        if (request == null ||
            string.IsNullOrWhiteSpace(request.InterfaceId))
        {
            throw new IdsValidationException(
                "interfaceId is required.");
        }

        var sensor = await _dbContext.Sensors
            .FirstOrDefaultAsync(
                x => x.SensorId == sensorId,
                cancellationToken);

        if (sensor == null)
        {
            return null;
        }

        var interfaces = DeserializeInterfaces(sensor.InterfacesJson);

        var match = interfaces.FirstOrDefault(x =>
            string.Equals(
                x.Id,
                request.InterfaceId,
                StringComparison.OrdinalIgnoreCase));

        if (match == null)
        {
            throw new IdsValidationException(
                "The requested interface was not reported by this sensor. Refresh the sensor status and choose a reported interface.");
        }

        if (!match.IsUp)
        {
            throw new IdsValidationException(
                "The requested interface is not currently up according to the last sensor heartbeat.");
        }

        sensor.DesiredInterfaceId = match.Id;
        sensor.DesiredInterfaceSetAtUtc = DateTimeOffset.UtcNow;
        sensor.DesiredInterfaceSetByUserId = userId;

        await _dbContext.SaveChangesAsync(cancellationToken);

        await _auditLogService.LogAsync(
            userId,
            "SelectIdsInterface",
            nameof(Sensor),
            sensor.Id.ToString(CultureInfo.InvariantCulture),
            $"Requested capture interface '{match.Name}' ({match.Id}) for sensor {sensor.SensorId}.",
            ipAddress);

        return MapSensor(sensor);
    }

    // =====================================================
    // Normalization
    // =====================================================

    private string? TryNormalize(
        IdsEventDto? dto,
        string sensorId,
        string engine,
        string? engineVersion,
        DateTimeOffset now,
        out Alert? alert,
        out string? fingerprint,
        out DateTimeOffset eventTimestamp)
    {
        alert = null;
        fingerprint = null;
        eventTimestamp = now;

        if (dto == null)
        {
            return "The event is null.";
        }

        var eventType = (dto.EventType ?? string.Empty)
            .Trim()
            .ToLowerInvariant();

        if (eventType.Length == 0 ||
            eventType.Length > 40 ||
            eventType.Any(character =>
                !char.IsLetterOrDigit(character) &&
                character != '_' &&
                character != '-'))
        {
            return "eventType is invalid.";
        }

        if (!TryParseEventTimestamp(dto.Timestamp, out eventTimestamp))
        {
            return "timestamp is missing or is not a valid ISO-8601/EVE timestamp.";
        }

        if (eventTimestamp < new DateTimeOffset(2000, 1, 1, 0, 0, 0, TimeSpan.Zero) ||
            eventTimestamp > now.AddMinutes(10))
        {
            return "timestamp is outside the accepted range.";
        }

        if (!TryNormalizeIp(dto.SourceIp, out var sourceIp))
        {
            return "sourceIp is not a valid IP address.";
        }

        if (!TryNormalizeIp(dto.DestinationIp, out var destinationIp))
        {
            return "destinationIp is not a valid IP address.";
        }

        if (!IsValidPort(dto.SourcePort) ||
            !IsValidPort(dto.DestinationPort))
        {
            return "sourcePort or destinationPort is outside 0-65535.";
        }

        if (dto.RawEvent != null &&
            dto.RawEvent.Length > _settings.MaxRawEventLength)
        {
            return $"rawEvent exceeds the {_settings.MaxRawEventLength} character limit.";
        }

        if (!string.IsNullOrWhiteSpace(dto.FlowId) &&
            dto.FlowId.Length > 100)
        {
            return "flowId exceeds 100 characters.";
        }

        if (!string.IsNullOrWhiteSpace(dto.CommunityId) &&
            dto.CommunityId.Length > 100)
        {
            return "communityId exceeds 100 characters.";
        }

        if (!string.Equals(eventType, "alert", StringComparison.Ordinal))
        {
            return null;
        }

        if (string.IsNullOrWhiteSpace(sourceIp) ||
            string.IsNullOrWhiteSpace(destinationIp))
        {
            return "alert events require sourceIp and destinationIp.";
        }

        if (dto.Alert == null ||
            dto.Alert.SignatureId == null ||
            string.IsNullOrWhiteSpace(dto.Alert.Signature))
        {
            return "alert events require alert.signatureId and alert.signature.";
        }

        if (dto.Alert.Signature.Length > 500)
        {
            return "alert.signature exceeds 500 characters.";
        }

        if (dto.Alert.SignatureId <= 0)
        {
            return "alert.signatureId must be positive.";
        }

        fingerprint = ComputeFingerprint(
            sensorId,
            engine,
            eventTimestamp,
            eventType,
            dto.FlowId,
            dto.CommunityId,
            sourceIp,
            dto.SourcePort,
            destinationIp,
            dto.DestinationPort,
            dto.Protocol,
            dto.Alert.SignatureId,
            dto.Alert.Rev);

        var ruleId = string.Create(
            CultureInfo.InvariantCulture,
            $"{dto.Alert.Gid ?? 1}:{dto.Alert.SignatureId}:{dto.Alert.Rev ?? 0}");

        alert = new Alert
        {
            OccurredAt = eventTimestamp,
            PacketNumber = 0,
            Protocol = ParseProtocol(dto.Protocol, dto.ApplicationProtocol),
            PacketGenerator = engine,
            PacketLength = 0,
            Direction = string.Empty,
            SourceIp = sourceIp!,
            SourcePort = dto.SourcePort,
            DestinationIp = destinationIp!,
            DestinationPort = dto.DestinationPort,
            SnortRule = ruleId,
            Action = Truncate(dto.Alert.Action, 50) ?? string.Empty,
            Message = Truncate(dto.Alert.Signature, 500),
            Severity = MapSeverity(dto.Alert.Severity),
            Status = AlertStatus.New,
            RawPayload = TruncateRaw(dto.RawEvent, _settings.MaxRawEventLength),
            Engine = engine,
            EngineVersion = Truncate(engineVersion, 50),
            ExternalEventId = Truncate(dto.EventId, 100),
            EventFingerprint = fingerprint,
            CommunityId = Truncate(dto.CommunityId, 100),
            FlowId = Truncate(dto.FlowId, 100),
            SignatureId = dto.Alert.SignatureId.Value.ToString(CultureInfo.InvariantCulture),
            SignatureRevision = dto.Alert.Rev?.ToString(CultureInfo.InvariantCulture),
            Category = Truncate(dto.Alert.Category, 200),
            ApplicationProtocol = Truncate(dto.ApplicationProtocol, 50),
            IngestedAt = now,
            CreatedAt = now
        };

        return null;
    }

    public static string ComputeFingerprint(
        string sensorId,
        string engine,
        DateTimeOffset timestamp,
        string eventType,
        string? flowId,
        string? communityId,
        string? sourceIp,
        int? sourcePort,
        string? destinationIp,
        int? destinationPort,
        string? protocol,
        long? signatureId,
        long? revision)
    {
        var canonical = string.Join(
            '\n',
            sensorId.Trim().ToLowerInvariant(),
            engine.Trim().ToLowerInvariant(),
            timestamp.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture),
            eventType.Trim().ToLowerInvariant(),
            (flowId ?? string.Empty).Trim(),
            (communityId ?? string.Empty).Trim().ToLowerInvariant(),
            (sourceIp ?? string.Empty).Trim(),
            sourcePort?.ToString(CultureInfo.InvariantCulture) ?? string.Empty,
            (destinationIp ?? string.Empty).Trim(),
            destinationPort?.ToString(CultureInfo.InvariantCulture) ?? string.Empty,
            (protocol ?? string.Empty).Trim().ToLowerInvariant(),
            signatureId?.ToString(CultureInfo.InvariantCulture) ?? string.Empty,
            revision?.ToString(CultureInfo.InvariantCulture) ?? string.Empty);

        return Convert.ToHexString(
                SHA256.HashData(
                    Encoding.UTF8.GetBytes(canonical)))
            .ToLowerInvariant();
    }

    public static bool TryParseEventTimestamp(
        string? value,
        out DateTimeOffset timestamp)
    {
        timestamp = default;

        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        value = value.Trim();

        if (DateTimeOffset.TryParse(
            value,
            CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal |
            DateTimeStyles.AdjustToUniversal,
            out timestamp))
        {
            return true;
        }

        // Suricata EVE uses +0000 rather than +00:00.
        if (value.Length >= 5)
        {
            var offset = value[^5..];

            if ((offset[0] == '+' || offset[0] == '-') &&
                offset[1..].All(char.IsDigit))
            {
                var normalized =
                    value[..^2] + ":" + value[^2..];

                if (DateTimeOffset.TryParse(
                    normalized,
                    CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeUniversal |
                    DateTimeStyles.AdjustToUniversal,
                    out timestamp))
                {
                    return true;
                }
            }
        }

        return false;
    }

    public static AlertSeverity MapSeverity(int? suricataSeverity) =>
        suricataSeverity switch
        {
            1 => AlertSeverity.High,
            2 => AlertSeverity.Medium,
            3 => AlertSeverity.Low,
            _ => AlertSeverity.Info
        };

    public static ProtocolType ParseProtocol(
        string? protocol,
        string? applicationProtocol)
    {
        var app = (applicationProtocol ?? string.Empty)
            .Trim()
            .ToUpperInvariant();

        if (app is "HTTP")
        {
            return ProtocolType.HTTP;
        }

        if (app is "TLS" or "HTTPS")
        {
            return ProtocolType.HTTPS;
        }

        if (app is "DNS")
        {
            return ProtocolType.DNS;
        }

        return (protocol ?? string.Empty)
            .Trim()
            .ToUpperInvariant() switch
        {
            "TCP" => ProtocolType.TCP,
            "UDP" => ProtocolType.UDP,
            "ICMP" or "IPV6-ICMP" or "ICMPV6" => ProtocolType.ICMP,
            "HTTP" => ProtocolType.HTTP,
            "HTTPS" => ProtocolType.HTTPS,
            "DNS" => ProtocolType.DNS,
            "ARP" => ProtocolType.ARP,
            "" => ProtocolType.Unknown,
            _ => ProtocolType.Other
        };
    }

    // =====================================================
    // Persistence helpers
    // =====================================================

    private async Task<Sensor> GetOrCreateSensorAsync(
        string sensorId,
        string? engine,
        string? engineVersion,
        string? agentVersion,
        CancellationToken cancellationToken)
    {
        var sensor = await _dbContext.Sensors
            .FirstOrDefaultAsync(
                x => x.SensorId == sensorId,
                cancellationToken);

        if (sensor != null)
        {
            return sensor;
        }

        sensor = new Sensor
        {
            SensorId = sensorId,
            Name = sensorId,
            Engine = NormalizeEngine(engine),
            EngineVersion = Truncate(engineVersion, 50),
            AgentVersion = Truncate(agentVersion, 50),
            Status = "Unknown",
            CreatedAt = DateTimeOffset.UtcNow
        };

        _dbContext.Sensors.Add(sensor);

        try
        {
            await _dbContext.SaveChangesAsync(cancellationToken);
        }
        catch (DbUpdateException)
        {
            // A concurrent heartbeat may have registered the same sensor.
            _dbContext.Entry(sensor).State = EntityState.Detached;

            sensor = await _dbContext.Sensors
                .FirstOrDefaultAsync(
                    x => x.SensorId == sensorId,
                    cancellationToken);

            if (sensor == null)
            {
                throw;
            }
        }

        return sensor;
    }

    private async Task MatchDevicesAsync(
        IReadOnlyCollection<Alert> alerts,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        var addresses = alerts
            .SelectMany(x => new[] { x.SourceIp, x.DestinationIp })
            .Where(x => !string.IsNullOrWhiteSpace(x))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (addresses.Count == 0)
        {
            return;
        }

        var devices = await _dbContext.Devices
            .Where(x => addresses.Contains(x.IpAddress))
            .ToListAsync(cancellationToken);

        if (devices.Count == 0)
        {
            return;
        }

        var byAddress = devices.ToDictionary(
            x => x.IpAddress,
            StringComparer.OrdinalIgnoreCase);

        foreach (var alert in alerts)
        {
            if (byAddress.TryGetValue(alert.SourceIp, out var device) ||
                byAddress.TryGetValue(alert.DestinationIp, out device))
            {
                alert.DeviceId = device.Id;
                device.LastSeen = now;
            }
        }
    }

    private async Task<List<Alert>> PersistAlertsAsync(
        List<Alert> alerts,
        IdsIngestionResponse response,
        CancellationToken cancellationToken)
    {
        _dbContext.Alerts.AddRange(alerts);

        try
        {
            await _dbContext.SaveChangesAsync(cancellationToken);
            return alerts;
        }
        catch (DbUpdateException ex)
        {
            _logger.LogWarning(
                ex,
                "Bulk IDS alert insert failed. Retrying individually to preserve idempotency.");

            foreach (var alert in alerts)
            {
                _dbContext.Entry(alert).State = EntityState.Detached;
            }
        }

        var persisted = new List<Alert>();

        foreach (var alert in alerts)
        {
            var exists = await _dbContext.Alerts
                .AsNoTracking()
                .AnyAsync(
                    x => x.EventFingerprint == alert.EventFingerprint,
                    cancellationToken);

            if (exists)
            {
                response.Duplicates++;
                response.Accepted++;
                continue;
            }

            _dbContext.Alerts.Add(alert);

            try
            {
                await _dbContext.SaveChangesAsync(cancellationToken);
                persisted.Add(alert);
            }
            catch (DbUpdateException)
            {
                _dbContext.Entry(alert).State = EntityState.Detached;

                var nowExists = await _dbContext.Alerts
                    .AsNoTracking()
                    .AnyAsync(
                        x => x.EventFingerprint == alert.EventFingerprint,
                        cancellationToken);

                if (nowExists)
                {
                    response.Duplicates++;
                    response.Accepted++;
                    continue;
                }

                response.Rejected.Add(new IdsRejectedEvent
                {
                    EventId = alert.ExternalEventId,
                    Fingerprint = alert.EventFingerprint,
                    Reason = "The database rejected the event.",
                    Permanent = false
                });
            }
        }

        return persisted;
    }

    private async Task NotifySafelyAsync(Alert alert)
    {
        try
        {
            await _notificationService.NotifyNewAlertAsync(
                AlertResponseMapper.Map(alert));
        }
        catch (Exception ex)
        {
            _logger.LogError(
                ex,
                "IDS alert {AlertId} was persisted, but notification delivery failed.",
                alert.Id);
        }
    }

    // =====================================================
    // Mapping / parsing helpers
    // =====================================================

    private SensorResponse MapSensor(
        Sensor sensor,
        DateTimeOffset? now = null)
    {
        var checkedAt = now ?? DateTimeOffset.UtcNow;
        var timeout = TimeSpan.FromSeconds(
            Math.Max(15, _settings.HeartbeatTimeoutSeconds));
        var isOnline =
            sensor.LastHeartbeatAtUtc.HasValue &&
            checkedAt - sensor.LastHeartbeatAtUtc.Value <= timeout;

        var reason = !sensor.LastHeartbeatAtUtc.HasValue
            ? "No heartbeat has been received from this sensor."
            : !isOnline
                ? $"Last heartbeat was {FormatAge(checkedAt - sensor.LastHeartbeatAtUtc.Value)} ago; the reported state is historical."
                : $"Heartbeat is current (within {timeout.TotalSeconds:0}s). Engine state is Agent-reported.";

        return new SensorResponse
        {
            SensorId = sensor.SensorId,
            Name = sensor.Name,
            HostName = sensor.HostName,
            Engine = sensor.Engine,
            EngineVersion = sensor.EngineVersion,
            AgentVersion = sensor.AgentVersion,
            MonitoringMode = sensor.MonitoringMode,
            Status = sensor.Status,
            AgentStatus = sensor.AgentStatus,
            CaptureStatus = sensor.CaptureStatus,
            IsOnline = isOnline,
            StatusReason = reason,
            SelectedInterfaceId = sensor.SelectedInterfaceId,
            SelectedInterfaceName = sensor.SelectedInterfaceName,
            SelectedInterfaceDescription = sensor.SelectedInterfaceDescription,
            CaptureInterface = sensor.CaptureInterface,
            DesiredInterfaceId = sensor.DesiredInterfaceId,
            LastError = sensor.LastError,
            LastErrorAtUtc = sensor.LastErrorAtUtc,
            LastHeartbeatAtUtc = sensor.LastHeartbeatAtUtc,
            LastEventAtUtc = sensor.LastEventAtUtc,
            LastCaptureEvidenceAtUtc = sensor.LastCaptureEvidenceAtUtc,
            CaptureStartedAtUtc = sensor.CaptureStartedAtUtc,
            PendingQueueCount = sensor.PendingQueueCount,
            QueueCapacity = sensor.QueueCapacity,
            DeliveredEventCount = sensor.DeliveredEventCount,
            AlertsReceivedCount = sensor.AlertsReceivedCount,
            EventsReceivedCount = sensor.EventsReceivedCount,
            PacketsCaptured = sensor.PacketsCaptured,
            CaptureDrops = sensor.CaptureDrops,
            EventsPerMinute = sensor.EventsPerMinute,
            RulesetVersion = sensor.RulesetVersion,
            Interfaces = DeserializeInterfaces(sensor.InterfacesJson)
        };
    }

    private static string SerializeInterfaces(
        List<IdsInterfaceDto>? interfaces)
    {
        if (interfaces == null || interfaces.Count == 0)
        {
            return "[]";
        }

        var sanitized = interfaces
            .Where(x =>
                !string.IsNullOrWhiteSpace(x.Id) &&
                x.Id.Length <= 300 &&
                x.Name.Length <= 255)
            .Take(64)
            .Select(x => new IdsInterfaceDto
            {
                Id = x.Id,
                Name = Truncate(x.Name, 255) ?? string.Empty,
                Description = Truncate(x.Description, 500),
                MacAddress = Truncate(x.MacAddress, 50),
                InterfaceType = Truncate(x.InterfaceType, 50),
                Status = Truncate(x.Status, 50),
                SpeedBitsPerSecond = x.SpeedBitsPerSecond,
                IPv4Addresses = x.IPv4Addresses
                    .Where(ip => TryNormalizeIp(ip, out _))
                    .Take(16)
                    .ToList(),
                IPv6Addresses = x.IPv6Addresses
                    .Where(ip => TryNormalizeIp(ip, out _))
                    .Take(16)
                    .ToList(),
                IsUp = x.IsUp,
                SupportsCapture = x.SupportsCapture
            })
            .ToList();

        return JsonSerializer.Serialize(sanitized);
    }

    private static List<IdsInterfaceDto> DeserializeInterfaces(
        string? json)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return new List<IdsInterfaceDto>();
        }

        try
        {
            return JsonSerializer.Deserialize<List<IdsInterfaceDto>>(json)
                ?? new List<IdsInterfaceDto>();
        }
        catch (JsonException)
        {
            return new List<IdsInterfaceDto>();
        }
    }

    private static bool IsValidSensorId(string? sensorId) =>
        !string.IsNullOrWhiteSpace(sensorId) &&
        sensorId.Length <= 100 &&
        sensorId.All(character =>
            char.IsLetterOrDigit(character) ||
            character == '.' ||
            character == '_' ||
            character == '-');

    private static bool TryNormalizeIp(
        string? value,
        out string? normalized)
    {
        normalized = null;

        if (string.IsNullOrWhiteSpace(value))
        {
            return true;
        }

        if (!IPAddress.TryParse(value.Trim(), out var address))
        {
            return false;
        }

        normalized = address.ToString();
        return true;
    }

    private static bool IsValidPort(int? port) =>
        !port.HasValue || port.Value is >= 0 and <= 65535;

    private static string NormalizeEngine(string? engine)
    {
        var normalized = (engine ?? "suricata")
            .Trim()
            .ToLowerInvariant();

        return normalized switch
        {
            "suricata" => "suricata",
            "snort" => "snort",
            "" => "suricata",
            _ => "suricata"
        };
    }

    private static string NormalizeStatus(string status) =>
        AllowedStatuses.First(x =>
            x.Equals(status, StringComparison.OrdinalIgnoreCase));

    private static string NormalizeMode(string mode) =>
        AllowedMonitoringModes.First(x =>
            x.Equals(mode, StringComparison.OrdinalIgnoreCase));

    private static DateTimeOffset? NormalizeTimestamp(
        DateTimeOffset? value)
    {
        if (!value.HasValue)
        {
            return null;
        }

        var utc = value.Value.ToUniversalTime();

        return utc.Year is < 2000 or > 2200
            ? null
            : utc;
    }

    private static string? Truncate(
        string? value,
        int maxLength)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        var trimmed = value.Trim();

        return trimmed.Length <= maxLength
            ? trimmed
            : trimmed[..maxLength];
    }

    private static string? TruncateRaw(
        string? raw,
        int maxLength)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        return raw.Length <= maxLength
            ? raw
            : raw[..maxLength];
    }

    private static string FormatAge(TimeSpan age)
    {
        if (age.TotalSeconds < 60)
        {
            return $"{Math.Max(0, age.TotalSeconds):0} seconds";
        }

        if (age.TotalMinutes < 60)
        {
            return $"{age.TotalMinutes:0} minutes";
        }

        return $"{age.TotalHours:0.0} hours";
    }
}
