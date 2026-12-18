using System.Globalization;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using NetSentinel.API.Data;
using NetSentinel.API.DTOs.Capture;
using NetSentinel.API.DTOs.Ids;
using NetSentinel.API.Models.Entities;
using NetSentinel.API.Models.Settings;
using NetSentinel.API.Services.Artifacts;
using NetSentinel.API.Services.Interfaces;

namespace NetSentinel.API.Services;

/// <summary>
/// Authorized capture jobs and Agent coordination. The backend never captures
/// packets or executes commands: it records operator intent, hands validated
/// jobs to the authenticated Windows Agent and stores the uploaded artifact.
/// </summary>
public sealed class CaptureService : ICaptureService
{
    private static readonly SemaphoreSlim ClaimGate = new(1, 1);

    private readonly NetSentinelDbContext _dbContext;
    private readonly ArtifactStorage _storage;
    private readonly ArtifactStorageOptions _options;
    private readonly IdsSettings _idsSettings;
    private readonly IAuditLogService _auditLogService;
    private readonly ILogger<CaptureService> _logger;

    public CaptureService(
        NetSentinelDbContext dbContext,
        ArtifactStorage storage,
        IOptions<ArtifactStorageOptions> options,
        IOptions<IdsSettings> idsSettings,
        IAuditLogService auditLogService,
        ILogger<CaptureService> logger)
    {
        _dbContext = dbContext;
        _storage = storage;
        _options = options.Value;
        _idsSettings = idsSettings.Value;
        _auditLogService = auditLogService;
        _logger = logger;
    }

    public async Task<CaptureInterfaceResponse> GetInterfacesAsync(
        CancellationToken cancellationToken = default)
    {
        var now = DateTimeOffset.UtcNow;
        var timeout = TimeSpan.FromSeconds(
            Math.Max(15, _idsSettings.HeartbeatTimeoutSeconds));

        var sensor = await _dbContext.Sensors
            .AsNoTracking()
            .OrderByDescending(x => x.LastHeartbeatAtUtc)
            .FirstOrDefaultAsync(cancellationToken);

        if (sensor == null)
        {
            return new CaptureInterfaceResponse
            {
                AgentAvailable = false,
                Message =
                    "No Windows Agent has registered with this backend. Start NetSentinel.WindowsAgent before capturing.",
                CheckedAtUtc = now
            };
        }

        var isOnline =
            sensor.LastHeartbeatAtUtc.HasValue &&
            now - sensor.LastHeartbeatAtUtc.Value <= timeout;

        var interfaces = DeserializeInterfaces(sensor.InterfacesJson)
            .Where(x => x.SupportsCapture || x.IsUp)
            .ToList();

        return new CaptureInterfaceResponse
        {
            AgentAvailable = isOnline,
            SensorId = sensor.SensorId,
            SensorName = sensor.Name,
            AgentStatus = sensor.AgentStatus ?? sensor.Status,
            SensorStatus = sensor.Status,
            Interfaces = interfaces,
            CheckedAtUtc = now,
            LastHeartbeatAtUtc = sensor.LastHeartbeatAtUtc,
            HeartbeatAgeSeconds = sensor.LastHeartbeatAtUtc.HasValue
                ? Math.Max(
                    0,
                    (now - sensor.LastHeartbeatAtUtc.Value).TotalSeconds)
                : null,
            HeartbeatIsCurrent = sensor.LastHeartbeatAtUtc.HasValue
                ? isOnline
                : null,
            HostName = sensor.HostName,
            AgentVersion = sensor.AgentVersion,
            Engine = sensor.Engine,
            EngineVersion = sensor.EngineVersion,
            CaptureStatus = sensor.CaptureStatus,
            MonitoringMode = sensor.MonitoringMode,
            LastError = sensor.LastError,
            LastErrorAtUtc = sensor.LastErrorAtUtc,
            CaptureCapableInterfaceCount = interfaces.Count(
                x => x.SupportsCapture),
            Message = !isOnline
                ? $"The Agent last reported {FormatAge(now - (sensor.LastHeartbeatAtUtc ?? now))} ago. Live capture requires a current heartbeat."
                : interfaces.Count == 0
                    ? "The Agent is online but has not reported a capture-capable network interface."
                    : "Interfaces are reported by the Agent. Capture capability still depends on Npcap and adapter permissions."
        };
    }

    public async Task<CaptureJobResponse> CreateAsync(
        CreateCaptureJobRequest request,
        int? userId,
        string? ipAddress,
        CancellationToken cancellationToken = default)
    {
        if (request == null)
        {
            throw new CaptureValidationException(
                "A capture request is required.");
        }

        if (!userId.HasValue)
        {
            throw new CaptureValidationException(
                "An authenticated account is required to start a capture.");
        }

        if (string.IsNullOrWhiteSpace(request.InterfaceId) ||
            request.InterfaceId.Length > 300)
        {
            throw new CaptureValidationException(
                "A valid interfaceId reported by the Agent is required.");
        }

        var duration = Math.Clamp(
            request.DurationSeconds,
            5,
            Math.Max(5, _options.MaxCaptureDurationSeconds));

        if (request.DurationSeconds >
            _options.MaxCaptureDurationSeconds)
        {
            throw new CaptureValidationException(
                $"The duration must not exceed {_options.MaxCaptureDurationSeconds} seconds.");
        }

        var maxBytes = request.MaxBytes > 0
            ? request.MaxBytes
            : _options.MaxCaptureBytes;

        if (maxBytes < 64 * 1024)
        {
            throw new CaptureValidationException(
                "The capture size limit must be at least 65536 bytes.");
        }

        if (maxBytes > _options.MaxCaptureBytes)
        {
            throw new CaptureValidationException(
                $"The capture size limit must not exceed {_options.MaxCaptureBytes} bytes.");
        }

        var filter = NormalizeFilter(request.Filter);

        var sensor = await GetOnlineSensorAsync(cancellationToken);
        var interfaces = DeserializeInterfaces(sensor.InterfacesJson);

        var match = interfaces.FirstOrDefault(x =>
            string.Equals(
                x.Id,
                request.InterfaceId.Trim(),
                StringComparison.OrdinalIgnoreCase));

        if (match == null)
        {
            throw new CaptureValidationException(
                "The requested interface was not reported by the active Agent. Refresh the interface list and choose a reported adapter.");
        }

        if (!match.IsUp)
        {
            throw new CaptureValidationException(
                "The requested interface is not currently up according to the latest Agent heartbeat.");
        }

        if (!match.SupportsCapture)
        {
            throw new CaptureValidationException(
                "The Agent reported that this interface does not support capture.");
        }

        var activeJobs = await _dbContext.CaptureJobs
            .AsNoTracking()
            .CountAsync(
                x => x.SensorId == sensor.SensorId &&
                     (x.Status == CaptureJobStatus.Pending ||
                      x.Status == CaptureJobStatus.Running),
                cancellationToken);

        if (activeJobs >=
            Math.Max(1, _options.MaxConcurrentCapturesPerSensor))
        {
            throw new CaptureConflictException(
                "This Agent already has an active capture. Stop it or wait for it to finish before starting another.");
        }

        var job = new CaptureJob
        {
            SensorId = sensor.SensorId,
            InterfaceId = match.Id,
            InterfaceName = match.Name,
            Filter = filter,
            MaxDurationSeconds = duration,
            MaxBytes = maxBytes,
            Status = CaptureJobStatus.Pending,
            RequestedByUserId = userId,
            CreatedAt = DateTimeOffset.UtcNow
        };

        _dbContext.CaptureJobs.Add(job);
        await _dbContext.SaveChangesAsync(cancellationToken);

        await _auditLogService.LogAsync(
            userId,
            "StartPacketCapture",
            nameof(CaptureJob),
            job.Id.ToString("D"),
            $"Requested a {duration}s capture on {match.Name} (limit {maxBytes} bytes, filter '{filter ?? "none"}').",
            ipAddress);

        _logger.LogInformation(
            "Capture job {JobId} queued for sensor {SensorId} on interface {InterfaceId}.",
            job.Id,
            job.SensorId,
            job.InterfaceId);

        return Map(job);
    }

    public async Task<IReadOnlyList<CaptureJobResponse>> GetJobsAsync(
        int? userId,
        CancellationToken cancellationToken = default)
    {
        if (!userId.HasValue)
        {
            return Array.Empty<CaptureJobResponse>();
        }

        var jobs = await _dbContext.CaptureJobs
            .AsNoTracking()
            .Where(x => x.RequestedByUserId == userId.Value)
            .OrderByDescending(x => x.CreatedAt)
            .Take(50)
            .ToListAsync(cancellationToken);

        return jobs.Select(Map).ToList();
    }

    public async Task<CaptureJobResponse?> GetJobAsync(
        Guid id,
        int? userId,
        CancellationToken cancellationToken = default)
    {
        if (!userId.HasValue)
        {
            return null;
        }

        var job = await _dbContext.CaptureJobs
            .AsNoTracking()
            .FirstOrDefaultAsync(
                x => x.Id == id &&
                     x.RequestedByUserId == userId.Value,
                cancellationToken);

        return job == null ? null : Map(job);
    }

    public async Task<CaptureJobResponse?> RequestStopAsync(
        Guid id,
        int? userId,
        string? ipAddress,
        CancellationToken cancellationToken = default)
    {
        if (!userId.HasValue)
        {
            return null;
        }

        var job = await _dbContext.CaptureJobs
            .FirstOrDefaultAsync(
                x => x.Id == id &&
                     x.RequestedByUserId == userId.Value,
                cancellationToken);

        if (job == null)
        {
            return null;
        }

        if (job.Status == CaptureJobStatus.Pending)
        {
            job.Status = CaptureJobStatus.Cancelled;
            job.CompletedAt = DateTimeOffset.UtcNow;
            job.StopRequested = true;
        }
        else if (job.Status == CaptureJobStatus.Running)
        {
            job.StopRequested = true;
        }

        await _dbContext.SaveChangesAsync(cancellationToken);

        await _auditLogService.LogAsync(
            userId,
            "StopPacketCapture",
            nameof(CaptureJob),
            job.Id.ToString("D"),
            "Requested that the active packet capture stop.",
            ipAddress);

        return Map(job);
    }

    public async Task<AgentCaptureJobResponse?> ClaimNextAsync(
        string sensorId,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(sensorId))
        {
            return null;
        }

        await ClaimGate.WaitAsync(cancellationToken);

        try
        {
            var job = await _dbContext.CaptureJobs
                .Where(x =>
                    x.SensorId == sensorId &&
                    x.Status == CaptureJobStatus.Pending)
                .OrderBy(x => x.CreatedAt)
                .FirstOrDefaultAsync(cancellationToken);

            if (job == null)
            {
                return null;
            }

            job.Status = CaptureJobStatus.Running;
            job.StartedAt = DateTimeOffset.UtcNow;
            job.LastProgressAt = job.StartedAt;

            await _dbContext.SaveChangesAsync(cancellationToken);

            _logger.LogInformation(
                "Capture job {JobId} claimed by sensor {SensorId}.",
                job.Id,
                sensorId);

            return new AgentCaptureJobResponse
            {
                Id = job.Id,
                SensorId = job.SensorId,
                InterfaceId = job.InterfaceId,
                InterfaceName = job.InterfaceName,
                Filter = job.Filter,
                MaxDurationSeconds = job.MaxDurationSeconds,
                MaxBytes = job.MaxBytes,
                StopRequested = false
            };
        }
        finally
        {
            ClaimGate.Release();
        }
    }

    public async Task<AgentCaptureProgressResponse> ReportProgressAsync(
        string sensorId,
        Guid id,
        AgentCaptureProgressRequest request,
        CancellationToken cancellationToken = default)
    {
        var job = await _dbContext.CaptureJobs
            .FirstOrDefaultAsync(
                x => x.Id == id &&
                     x.SensorId == sensorId,
                cancellationToken);

        if (job == null)
        {
            throw new CaptureConflictException(
                "The capture job does not exist for this sensor.");
        }

        if (job.Status is CaptureJobStatus.Completed or
            CaptureJobStatus.Failed or
            CaptureJobStatus.Cancelled)
        {
            return new AgentCaptureProgressResponse
            {
                StopRequested = true
            };
        }

        if (string.Equals(
                request.Status,
                "Failed",
                StringComparison.OrdinalIgnoreCase))
        {
            job.Status = CaptureJobStatus.Failed;
            job.Error = Truncate(request.Error, 2000);
            job.CompletedAt = DateTimeOffset.UtcNow;
            await _dbContext.SaveChangesAsync(cancellationToken);

            return new AgentCaptureProgressResponse
            {
                StopRequested = true
            };
        }

        job.BytesWritten = Math.Max(0, request.BytesWritten);
        job.LastProgressAt = DateTimeOffset.UtcNow;
        await _dbContext.SaveChangesAsync(cancellationToken);

        return new AgentCaptureProgressResponse
        {
            StopRequested = job.StopRequested
        };
    }

    public async Task<CaptureJobResponse> UploadArtifactAsync(
        string sensorId,
        Guid id,
        Stream stream,
        string? fileName,
        string? sha256,
        CancellationToken cancellationToken = default)
    {
        var job = await _dbContext.CaptureJobs
            .FirstOrDefaultAsync(
                x => x.Id == id &&
                     x.SensorId == sensorId,
                cancellationToken);

        if (job == null)
        {
            throw new CaptureConflictException(
                "The capture job does not exist for this sensor.");
        }

        if (job.Status == CaptureJobStatus.Completed)
        {
            throw new CaptureConflictException(
                "The capture job is already completed.");
        }

        if (job.Status is CaptureJobStatus.Failed or
            CaptureJobStatus.Cancelled)
        {
            throw new CaptureConflictException(
                "The capture job is no longer accepting an artifact.");
        }

        var ownerId = job.RequestedByUserId ?? 0;

        StoredArtifactFile stored;

        try
        {
            stored = await _storage.SaveAsync(
                stream,
                ownerId,
                string.IsNullOrWhiteSpace(fileName)
                    ? "capture.pcap"
                    : fileName,
                null,
                job.MaxBytes + 2 * 1024 * 1024,
                cancellationToken,
                sha256);
        }
        catch (ArtifactValidationException exception)
        {
            throw new CaptureValidationException(exception.Message);
        }

        var artifact = new CaptureArtifact
        {
            Kind = "Capture",
            OriginalFileName = stored.OriginalFileName,
            StoredFileName = stored.StoredFileName,
            RelativePath = stored.RelativePath,
            Sha256 = stored.Sha256,
            SizeBytes = stored.SizeBytes,
            OwnerUserId = job.RequestedByUserId,
            SensorId = job.SensorId,
            InterfaceId = job.InterfaceId,
            InterfaceName = job.InterfaceName,
            CaptureFilter = job.Filter,
            CaptureStartedAtUtc = job.StartedAt,
            CaptureCompletedAtUtc = DateTimeOffset.UtcNow,
            CreatedAt = DateTimeOffset.UtcNow
        };

        _dbContext.CaptureArtifacts.Add(artifact);

        job.Artifact = artifact;
        job.ArtifactId = artifact.Id;
        job.Status = CaptureJobStatus.Completed;
        job.BytesWritten = stored.SizeBytes;
        job.CompletedAt = DateTimeOffset.UtcNow;
        job.Error = null;

        try
        {
            await _dbContext.SaveChangesAsync(cancellationToken);
        }
        catch
        {
            _storage.DeleteFile(stored.RelativePath);
            throw;
        }

        _logger.LogInformation(
            "Capture job {JobId} completed with artifact {ArtifactId} ({Bytes} bytes).",
            job.Id,
            artifact.Id,
            stored.SizeBytes);

        return Map(job);
    }

    public async Task FailAsync(
        string sensorId,
        Guid id,
        string? error,
        CancellationToken cancellationToken = default)
    {
        var job = await _dbContext.CaptureJobs
            .FirstOrDefaultAsync(
                x => x.Id == id &&
                     x.SensorId == sensorId,
                cancellationToken);

        if (job == null)
        {
            return;
        }

        if (job.Status is CaptureJobStatus.Completed or
            CaptureJobStatus.Cancelled)
        {
            return;
        }

        job.Status = CaptureJobStatus.Failed;
        job.Error = Truncate(error, 2000) ??
                    "The Agent reported that the capture failed.";
        job.CompletedAt = DateTimeOffset.UtcNow;

        await _dbContext.SaveChangesAsync(cancellationToken);
    }

    public async Task CleanupStaleJobsAsync(
        CancellationToken cancellationToken = default)
    {
        var now = DateTimeOffset.UtcNow;

        var pendingThreshold = now.AddMinutes(-5);

        var stalePending = await _dbContext.CaptureJobs
            .Where(x =>
                x.Status == CaptureJobStatus.Pending &&
                x.CreatedAt < pendingThreshold)
            .ToListAsync(cancellationToken);

        foreach (var job in stalePending)
        {
            job.Status = CaptureJobStatus.Failed;
            job.Error =
                "No Windows Agent claimed the capture within five minutes. Verify that NetSentinel.WindowsAgent is running and online.";
            job.CompletedAt = now;
        }

        var runningGrace = TimeSpan.FromSeconds(
            Math.Max(120, _options.MaxCaptureDurationSeconds + 120));

        var runningThreshold = now - runningGrace;

        var staleRunning = await _dbContext.CaptureJobs
            .Where(x =>
                x.Status == CaptureJobStatus.Running &&
                (x.LastProgressAt ?? x.StartedAt ?? x.CreatedAt) <
                runningThreshold)
            .ToListAsync(cancellationToken);

        foreach (var job in staleRunning)
        {
            job.Status = CaptureJobStatus.Failed;
            job.Error =
                "The Agent stopped reporting progress for this capture. The job was marked failed.";
            job.CompletedAt = now;
        }

        if (stalePending.Count > 0 || staleRunning.Count > 0)
        {
            await _dbContext.SaveChangesAsync(cancellationToken);

            _logger.LogWarning(
                "Capture cleanup marked {Pending} pending and {Running} running jobs as failed.",
                stalePending.Count,
                staleRunning.Count);
        }
    }

    private async Task<Sensor> GetOnlineSensorAsync(
        CancellationToken cancellationToken)
    {
        var now = DateTimeOffset.UtcNow;
        var timeout = TimeSpan.FromSeconds(
            Math.Max(15, _idsSettings.HeartbeatTimeoutSeconds));
        var threshold = now - timeout;

        var sensor = await _dbContext.Sensors
            .AsNoTracking()
            .Where(x =>
                x.LastHeartbeatAtUtc != null &&
                x.LastHeartbeatAtUtc >= threshold)
            .OrderByDescending(x => x.LastHeartbeatAtUtc)
            .FirstOrDefaultAsync(cancellationToken);

        if (sensor == null)
        {
            throw new CaptureAgentUnavailableException(
                "No Windows Agent is currently online. Start NetSentinel.WindowsAgent and verify its connection to this backend.");
        }

        return sensor;
    }

    private static string? NormalizeFilter(string? filter)
    {
        if (string.IsNullOrWhiteSpace(filter))
        {
            return null;
        }

        var trimmed = filter.Trim();

        if (trimmed.Length > 256)
        {
            throw new CaptureValidationException(
                "The capture filter must not exceed 256 characters.");
        }

        if (trimmed.Any(character =>
            char.IsControl(character) ||
            character is '"' or '\'' or '`' or ';' or '|' or '&' or
                '<' or '>' or '$'))
        {
            throw new CaptureValidationException(
                "The capture filter contains characters that are not accepted. Use a standard BPF expression such as 'tcp port 443'.");
        }

        return trimmed;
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

    private static CaptureJobResponse Map(CaptureJob job) =>
        new()
        {
            Id = job.Id,
            SensorId = job.SensorId,
            InterfaceId = job.InterfaceId,
            InterfaceName = job.InterfaceName,
            Filter = job.Filter,
            MaxDurationSeconds = job.MaxDurationSeconds,
            MaxBytes = job.MaxBytes,
            Status = job.Status,
            StopRequested = job.StopRequested,
            CreatedAt = job.CreatedAt,
            StartedAt = job.StartedAt,
            CompletedAt = job.CompletedAt,
            LastProgressAt = job.LastProgressAt,
            BytesWritten = job.BytesWritten,
            Error = job.Error,
            ArtifactId = job.ArtifactId
        };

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
