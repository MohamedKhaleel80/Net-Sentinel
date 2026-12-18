using System.Globalization;
using System.Net;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using NetSentinel.API.Data;
using NetSentinel.API.DTOs.Analysis;
using NetSentinel.API.DTOs.Common;
using NetSentinel.API.Models.Entities;
using NetSentinel.API.Models.Settings;
using NetSentinel.API.Services.Artifacts;
using NetSentinel.API.Services.Interfaces;

namespace NetSentinel.API.Services;

/// <summary>
/// Queues offline Suricata analysis of stored artifacts and stores sanitized
/// results. Results never enter the live alert pipeline, topology or SignalR
/// events.
/// </summary>
public sealed class AnalysisService : IAnalysisService
{
    private static readonly SemaphoreSlim LifecycleGate = new(1, 1);

    private static readonly JsonSerializerOptions JsonOptions =
        new(JsonSerializerDefaults.Web);

    private readonly NetSentinelDbContext _dbContext;
    private readonly ArtifactStorage _storage;
    private readonly ArtifactStorageOptions _options;
    private readonly IAuditLogService _auditLogService;
    private readonly ILogger<AnalysisService> _logger;

    public AnalysisService(
        NetSentinelDbContext dbContext,
        ArtifactStorage storage,
        IOptions<ArtifactStorageOptions> options,
        IAuditLogService auditLogService,
        ILogger<AnalysisService> logger)
    {
        _dbContext = dbContext;
        _storage = storage;
        _options = options.Value;
        _auditLogService = auditLogService;
        _logger = logger;
    }

    public async Task<AnalysisJobResponse> CreateAsync(
        Guid artifactId,
        int? userId,
        string? ipAddress,
        CancellationToken cancellationToken = default)
    {
        if (!userId.HasValue)
        {
            throw new AnalysisValidationException(
                "An authenticated account is required to start an analysis.");
        }

        var artifact = await _dbContext.CaptureArtifacts
            .AsNoTracking()
            .FirstOrDefaultAsync(
                x => x.Id == artifactId &&
                     x.OwnerUserId == userId.Value,
                cancellationToken);

        if (artifact == null)
        {
            throw new AnalysisNotFoundException(
                "The capture artifact was not found for this account.");
        }

        string absolutePath;

        try
        {
            absolutePath = _storage.ResolvePath(artifact.RelativePath);
        }
        catch (ArtifactValidationException exception)
        {
            throw new AnalysisValidationException(exception.Message);
        }

        if (!File.Exists(absolutePath))
        {
            throw new AnalysisValidationException(
                "The stored capture file is missing. Delete this artifact and upload it again.");
        }

        AnalysisJob job;

        // Serialize the duplicate check and insert so two simultaneous retry
        // taps cannot create two active attempts for the same artifact.
        await LifecycleGate.WaitAsync(cancellationToken);

        try
        {
            var active = await _dbContext.AnalysisJobs
                .AsNoTracking()
                .Where(x =>
                    x.ArtifactId == artifactId &&
                    x.RequestedByUserId == userId.Value &&
                    (x.Status == AnalysisJobStatus.Queued ||
                     x.Status == AnalysisJobStatus.Pending ||
                     x.Status == AnalysisJobStatus.Processing))
                .OrderByDescending(x => x.CreatedAt)
                .FirstOrDefaultAsync(cancellationToken);

            if (active != null)
            {
                return Map(active, artifact, null, includeResult: false);
            }

            job = new AnalysisJob
            {
                ArtifactId = artifactId,
                Status = AnalysisJobStatus.Queued,
                ProgressMessage =
                    "Waiting for a Windows Agent to claim the job.",
                RequestedByUserId = userId,
                CreatedAt = DateTimeOffset.UtcNow
            };

            _dbContext.AnalysisJobs.Add(job);
            await _dbContext.SaveChangesAsync(cancellationToken);
        }
        finally
        {
            LifecycleGate.Release();
        }

        await _auditLogService.LogAsync(
            userId,
            "StartOfflineAnalysis",
            nameof(AnalysisJob),
            job.Id.ToString("D"),
            $"Queued offline Suricata analysis for artifact {artifact.OriginalFileName}.",
            ipAddress);

        return Map(job, artifact, null, includeResult: false);
    }

    public async Task<IReadOnlyList<AnalysisJobResponse>> GetJobsAsync(
        int? userId,
        CancellationToken cancellationToken = default)
    {
        var page = await GetJobsPagedAsync(
            userId,
            page: 1,
            pageSize: 50,
            status: null,
            artifactId: null,
            cancellationToken);

        return page.Items;
    }

    public async Task<PagedResponse<AnalysisJobResponse>> GetJobsPagedAsync(
        int? userId,
        int page,
        int pageSize,
        string? status,
        Guid? artifactId,
        CancellationToken cancellationToken = default)
    {
        page = Math.Max(1, page);
        pageSize = Math.Clamp(pageSize, 1, 100);

        var response = new PagedResponse<AnalysisJobResponse>
        {
            Page = page,
            PageSize = pageSize
        };

        if (!userId.HasValue)
        {
            return response;
        }

        var query = _dbContext.AnalysisJobs
            .AsNoTracking()
            .Where(x => x.RequestedByUserId == userId.Value);

        if (artifactId.HasValue)
        {
            query = query.Where(x => x.ArtifactId == artifactId.Value);
        }

        if (!string.IsNullOrWhiteSpace(status))
        {
            var normalized = status.Trim();

            if (normalized.Equals(
                    "Active",
                    StringComparison.OrdinalIgnoreCase))
            {
                query = query.Where(x =>
                    x.Status == AnalysisJobStatus.Queued ||
                    x.Status == AnalysisJobStatus.Pending ||
                    x.Status == AnalysisJobStatus.Processing);
            }
            else if (normalized.Equals(
                         "CancelRequested",
                         StringComparison.OrdinalIgnoreCase))
            {
                query = query.Where(x =>
                    x.CancelRequested &&
                    (x.Status == AnalysisJobStatus.Queued ||
                     x.Status == AnalysisJobStatus.Pending ||
                     x.Status == AnalysisJobStatus.Processing));
            }
            else
            {
                var canonical = new[]
                {
                    AnalysisJobStatus.Queued,
                    AnalysisJobStatus.Pending,
                    AnalysisJobStatus.Processing,
                    AnalysisJobStatus.Completed,
                    AnalysisJobStatus.Failed,
                    AnalysisJobStatus.Cancelled
                }.FirstOrDefault(value => value.Equals(
                    normalized,
                    StringComparison.OrdinalIgnoreCase));

                if (canonical == null)
                {
                    throw new AnalysisValidationException(
                        "status must be Queued, Pending, Processing, Completed, Failed, Cancelled, Active or CancelRequested.");
                }

                query = query.Where(x => x.Status == canonical);
            }
        }

        var total = await query.CountAsync(cancellationToken);

        var jobs = await query
            .Include(x => x.Artifact)
            .OrderByDescending(x => x.CreatedAt)
            .Skip((page - 1) * pageSize)
            .Take(pageSize)
            .ToListAsync(cancellationToken);

        var jobIds = jobs.Select(x => x.Id).ToList();

        var results = jobIds.Count == 0
            ? new List<AnalysisResult>()
            : await _dbContext.AnalysisResults
                .AsNoTracking()
                .Where(x => jobIds.Contains(x.AnalysisJobId))
                .ToListAsync(cancellationToken);

        var resultsByJob = results
            .GroupBy(x => x.AnalysisJobId)
            .ToDictionary(
                group => group.Key,
                group => group.First());

        response.Items = jobs
            .Select(job =>
            {
                resultsByJob.TryGetValue(job.Id, out var result);
                return Map(job, job.Artifact, result, includeResult: false);
            })
            .ToList();
        response.TotalCount = total;
        response.TotalPages = (int)Math.Ceiling(total / (double)pageSize);
        response.HasNextPage = page * pageSize < total;

        return response;
    }

    public async Task<AnalysisQueueCounts> GetQueueCountsAsync(
        int? userId,
        CancellationToken cancellationToken = default)
    {
        if (!userId.HasValue)
        {
            return new AnalysisQueueCounts(0, 0, 0);
        }

        var counts = await _dbContext.AnalysisJobs
            .AsNoTracking()
            .Where(x =>
                x.RequestedByUserId == userId.Value &&
                (x.Status == AnalysisJobStatus.Queued ||
                 x.Status == AnalysisJobStatus.Pending ||
                 x.Status == AnalysisJobStatus.Processing))
            .GroupBy(x => x.Status)
            .Select(group => new
            {
                Status = group.Key,
                Count = group.Count()
            })
            .ToListAsync(cancellationToken);

        return new AnalysisQueueCounts(
            counts.FirstOrDefault(x =>
                x.Status == AnalysisJobStatus.Queued)?.Count ?? 0,
            counts.FirstOrDefault(x =>
                x.Status == AnalysisJobStatus.Pending)?.Count ?? 0,
            counts.FirstOrDefault(x =>
                x.Status == AnalysisJobStatus.Processing)?.Count ?? 0);
    }

    public async Task<AnalysisJobResponse?> GetJobAsync(
        Guid id,
        int? userId,
        CancellationToken cancellationToken = default)
    {
        if (!userId.HasValue)
        {
            return null;
        }

        var job = await _dbContext.AnalysisJobs
            .AsNoTracking()
            .Include(x => x.Artifact)
            .FirstOrDefaultAsync(
                x => x.Id == id &&
                     x.RequestedByUserId == userId.Value,
                cancellationToken);

        if (job == null)
        {
            return null;
        }

        var result = await _dbContext.AnalysisResults
            .AsNoTracking()
            .FirstOrDefaultAsync(
                x => x.AnalysisJobId == job.Id,
                cancellationToken);

        return Map(job, job.Artifact, result, includeResult: true);
    }

    public async Task<AnalysisJobResponse?> CancelAsync(
        Guid id,
        int? userId,
        string? ipAddress,
        CancellationToken cancellationToken = default)
    {
        if (!userId.HasValue)
        {
            return null;
        }

        AnalysisJob job;

        await LifecycleGate.WaitAsync(cancellationToken);

        try
        {
            job = await _dbContext.AnalysisJobs
                .Include(x => x.Artifact)
                .FirstOrDefaultAsync(
                    x => x.Id == id &&
                         x.RequestedByUserId == userId.Value,
                    cancellationToken);

            if (job == null)
            {
                return null;
            }

            if (job.Status is AnalysisJobStatus.Completed or
                AnalysisJobStatus.Failed or
                AnalysisJobStatus.Cancelled)
            {
                throw new AnalysisConflictException(
                    $"The analysis job is already {job.Status.ToLowerInvariant()} and can no longer be cancelled.");
            }

            if (job.Status == AnalysisJobStatus.Queued)
            {
                job.Status = AnalysisJobStatus.Cancelled;
                job.CancelRequested = true;
                job.CompletedAt = DateTimeOffset.UtcNow;
                job.ProgressMessage =
                    "Cancelled before an Agent claimed the job.";
                job.Error = null;
                await _dbContext.SaveChangesAsync(cancellationToken);
            }
            else if (job.Status is AnalysisJobStatus.Processing or
                     AnalysisJobStatus.Pending)
            {
                if (!job.CancelRequested)
                {
                    job.CancelRequested = true;
                    job.ProgressMessage =
                        "Cancellation requested. Waiting for the Agent to stop Suricata.";
                    await _dbContext.SaveChangesAsync(cancellationToken);
                }
            }
            else
            {
                throw new AnalysisConflictException(
                    "The analysis job is not in a cancellable state.");
            }
        }
        finally
        {
            LifecycleGate.Release();
        }

        await _auditLogService.LogAsync(
            userId,
            "CancelOfflineAnalysis",
            nameof(AnalysisJob),
            job.Id.ToString("D"),
            "Requested cancellation of an offline analysis job.",
            ipAddress);

        var result = await _dbContext.AnalysisResults
            .AsNoTracking()
            .FirstOrDefaultAsync(
                x => x.AnalysisJobId == job.Id,
                cancellationToken);

        return Map(job, job.Artifact, result, includeResult: true);
    }

    public async Task<AgentAnalysisJobResponse?> ClaimNextAsync(
        string sensorId,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(sensorId))
        {
            return null;
        }

        await LifecycleGate.WaitAsync(cancellationToken);

        try
        {
            for (var attempt = 0; attempt < 5; attempt++)
            {
                var job = await _dbContext.AnalysisJobs
                    .Include(x => x.Artifact)
                    .Where(x => x.Status == AnalysisJobStatus.Queued)
                    .OrderBy(x => x.CreatedAt)
                    .FirstOrDefaultAsync(cancellationToken);

                if (job?.Artifact == null)
                {
                    return null;
                }

                string path;

                try
                {
                    path = _storage.ResolvePath(job.Artifact.RelativePath);
                }
                catch (ArtifactValidationException)
                {
                    path = string.Empty;
                }

                if (!File.Exists(path))
                {
                    job.Status = AnalysisJobStatus.Failed;
                    job.Error =
                        "The stored capture file is missing. Upload the capture again.";
                    job.CompletedAt = DateTimeOffset.UtcNow;
                    await _dbContext.SaveChangesAsync(cancellationToken);
                    continue;
                }

                job.Status = AnalysisJobStatus.Processing;
                job.SensorId = sensorId;
                job.StartedAt = DateTimeOffset.UtcNow;
                job.ProgressMessage =
                    "Claimed by Agent. Downloading the capture file.";

                await _dbContext.SaveChangesAsync(cancellationToken);

                _logger.LogInformation(
                    "Analysis job {JobId} claimed by sensor {SensorId}.",
                    job.Id,
                    sensorId);

                return new AgentAnalysisJobResponse
                {
                    Id = job.Id,
                    ArtifactId = job.ArtifactId,
                    FileName = job.Artifact.OriginalFileName,
                    SizeBytes = job.Artifact.SizeBytes,
                    Sha256 = job.Artifact.Sha256,
                    SensorId = sensorId
                };
            }

            return null;
        }
        finally
        {
            LifecycleGate.Release();
        }
    }

    public async Task<AgentAnalysisProgressResponse> ReportProgressAsync(
        string sensorId,
        Guid id,
        AgentAnalysisProgressRequest request,
        CancellationToken cancellationToken = default)
    {
        var job = await _dbContext.AnalysisJobs
            .FirstOrDefaultAsync(
                x => x.Id == id &&
                     x.SensorId == sensorId,
                cancellationToken);

        if (job == null)
        {
            throw new AnalysisConflictException(
                "The analysis job does not exist for this sensor.");
        }

        if (job.Status != AnalysisJobStatus.Processing)
        {
            return new AgentAnalysisProgressResponse
            {
                CancelRequested = true
            };
        }

        if (!string.IsNullOrWhiteSpace(request?.Message))
        {
            job.ProgressMessage = Truncate(request.Message, 500);
            await _dbContext.SaveChangesAsync(cancellationToken);
        }

        return new AgentAnalysisProgressResponse
        {
            CancelRequested = job.CancelRequested
        };
    }

    public async Task<AnalysisSourceFile?> GetSourceFileAsync(
        string sensorId,
        Guid id,
        CancellationToken cancellationToken = default)
    {
        var job = await _dbContext.AnalysisJobs
            .AsNoTracking()
            .Include(x => x.Artifact)
            .FirstOrDefaultAsync(
                x => x.Id == id &&
                     x.SensorId == sensorId,
                cancellationToken);

        if (job?.Artifact == null ||
            job.Status != AnalysisJobStatus.Processing)
        {
            return null;
        }

        string path;

        try
        {
            path = _storage.ResolvePath(job.Artifact.RelativePath);
        }
        catch (ArtifactValidationException)
        {
            return null;
        }

        if (!File.Exists(path))
        {
            return null;
        }

        return new AnalysisSourceFile(
            path,
            job.Artifact.OriginalFileName,
            job.Artifact.SizeBytes);
    }

    public async Task<AnalysisJobResponse> CompleteAsync(
        string sensorId,
        Guid id,
        AgentAnalysisCompleteRequest request,
        CancellationToken cancellationToken = default)
    {
        var payload = ParseAndSanitizeResult(
            request ?? throw new AnalysisValidationException(
                "A result payload is required."));

        var resultJson = JsonSerializer.Serialize(payload, JsonOptions);

        if (System.Text.Encoding.UTF8.GetByteCount(resultJson) >
            _options.MaxAnalysisResultBytes)
        {
            throw new AnalysisValidationException(
                $"The sanitized analysis result exceeds the configured limit of {_options.MaxAnalysisResultBytes} bytes.");
        }

        AnalysisJob job;
        AnalysisResult result;

        await LifecycleGate.WaitAsync(cancellationToken);

        try
        {
            job = await _dbContext.AnalysisJobs
                .Include(x => x.Artifact)
                .FirstOrDefaultAsync(
                    x => x.Id == id &&
                         x.SensorId == sensorId,
                    cancellationToken);

            if (job == null)
            {
                throw new AnalysisConflictException(
                    "The analysis job does not exist for this sensor.");
            }

            if (job.Status == AnalysisJobStatus.Completed)
            {
                throw new AnalysisConflictException(
                    "The analysis job is already completed.");
            }

            if (job.Status is AnalysisJobStatus.Cancelled or
                AnalysisJobStatus.Failed)
            {
                throw new AnalysisConflictException(
                    "The analysis job is already finished and cannot accept a result.");
            }

            // Cancellation wins when it was accepted before this completion
            // commits. Persist the terminal Cancelled state so a late result
            // can never resurrect the job.
            if (job.CancelRequested)
            {
                job.Status = AnalysisJobStatus.Cancelled;
                job.CompletedAt = DateTimeOffset.UtcNow;
                job.ProgressMessage =
                    "Cancelled by the operator before the result was stored.";
                job.Error = null;
                await _dbContext.SaveChangesAsync(cancellationToken);

                throw new AnalysisConflictException(
                    "The analysis was cancelled by the operator before completion.");
            }

            if (job.Status != AnalysisJobStatus.Processing)
            {
                throw new AnalysisConflictException(
                    "The analysis job is not in a completable state.");
            }

            result = new AnalysisResult
            {
                AnalysisJobId = job.Id,
                ResultJson = resultJson,
                AlertCount = payload.Findings.Count,
                HighCount = payload.Findings.Count(x => x.Severity == 1),
                MediumCount = payload.Findings.Count(x => x.Severity == 2),
                LowCount = payload.Findings.Count(x => x.Severity == 3),
                CreatedAt = DateTimeOffset.UtcNow
            };

            _dbContext.AnalysisResults.Add(result);

            job.Status = AnalysisJobStatus.Completed;
            job.Engine = payload.Engine;
            job.EngineVersion = payload.EngineVersion;
            job.ProgressMessage = "Analysis completed.";
            job.CompletedAt = DateTimeOffset.UtcNow;
            job.Error = null;

            await _dbContext.SaveChangesAsync(cancellationToken);
        }
        finally
        {
            LifecycleGate.Release();
        }

        _logger.LogInformation(
            "Analysis job {JobId} completed: {Findings} findings ({High} high, {Medium} medium, {Low} low).",
            job.Id,
            result.AlertCount,
            result.HighCount,
            result.MediumCount,
            result.LowCount);

        return Map(job, job.Artifact, result, includeResult: true);
    }

    public async Task FailAsync(
        string sensorId,
        Guid id,
        string? error,
        CancellationToken cancellationToken = default)
    {
        AnalysisJob? job;
        var reportedFailure = false;

        await LifecycleGate.WaitAsync(cancellationToken);

        try
        {
            job = await _dbContext.AnalysisJobs
                .Include(x => x.Artifact)
                .FirstOrDefaultAsync(
                    x => x.Id == id &&
                         x.SensorId == sensorId,
                    cancellationToken);

            if (job == null)
            {
                return;
            }

            if (job.Status is AnalysisJobStatus.Completed or
                AnalysisJobStatus.Cancelled or
                AnalysisJobStatus.Failed)
            {
                return;
            }

            if (job.CancelRequested)
            {
                // Cancellation was accepted first. A later Agent failure must
                // not turn the terminal state into Failed.
                job.Status = AnalysisJobStatus.Cancelled;
                job.CompletedAt = DateTimeOffset.UtcNow;
                job.ProgressMessage =
                    "Cancelled by the operator while the Agent was stopping.";
                job.Error = null;
            }
            else
            {
                job.Status = AnalysisJobStatus.Failed;
                job.Error = Truncate(error, 2000) ??
                            "The Agent reported that the analysis failed.";
                job.CompletedAt = DateTimeOffset.UtcNow;
                job.ProgressMessage = "Analysis failed.";
                reportedFailure = true;
            }

            await _dbContext.SaveChangesAsync(cancellationToken);
        }
        finally
        {
            LifecycleGate.Release();
        }

        if (reportedFailure)
        {
            _logger.LogWarning(
                "Analysis job {JobId} failed: {Error}",
                job.Id,
                job.Error);
        }
    }

    public async Task MarkCancelledAsync(
        string sensorId,
        Guid id,
        string? reason,
        CancellationToken cancellationToken = default)
    {
        AnalysisJob job;

        await LifecycleGate.WaitAsync(cancellationToken);

        try
        {
            job = await _dbContext.AnalysisJobs
                .FirstOrDefaultAsync(
                    x => x.Id == id &&
                         x.SensorId == sensorId,
                    cancellationToken);

            if (job == null)
            {
                throw new AnalysisConflictException(
                    "The analysis job does not exist for this sensor.");
            }

            if (job.Status == AnalysisJobStatus.Completed)
            {
                throw new AnalysisConflictException(
                    "The analysis job is already completed; the stored result was kept.");
            }

            if (job.Status == AnalysisJobStatus.Failed)
            {
                throw new AnalysisConflictException(
                    "The analysis job is already failed and cannot be marked cancelled.");
            }

            if (job.Status == AnalysisJobStatus.Cancelled)
            {
                return;
            }

            job.Status = AnalysisJobStatus.Cancelled;
            job.CancelRequested = true;
            job.CompletedAt = DateTimeOffset.UtcNow;
            job.ProgressMessage = "Cancelled by the operator.";
            job.Error = null;

            await _dbContext.SaveChangesAsync(cancellationToken);
        }
        finally
        {
            LifecycleGate.Release();
        }

        _logger.LogInformation(
            "Analysis job {JobId} was cancelled by the operator on sensor {SensorId}.",
            job.Id,
            sensorId);
    }

    public async Task CleanupStaleJobsAsync(
        CancellationToken cancellationToken = default)
    {
        var timeoutSeconds = Math.Max(
            _options.AnalysisTimeoutSeconds,
            _options.MaxAgentAnalysisTimeoutSeconds);
        var graceSeconds = Math.Max(
            0,
            _options.AnalysisStaleGraceSeconds);
        var threshold = DateTimeOffset.UtcNow.AddSeconds(
            -(timeoutSeconds + graceSeconds));

        var stale = await _dbContext.AnalysisJobs
            .Where(x =>
                (x.Status == AnalysisJobStatus.Processing ||
                 x.Status == AnalysisJobStatus.Pending) &&
                (x.StartedAt ?? x.CreatedAt) < threshold)
            .ToListAsync(cancellationToken);

        var staleQueuedThreshold =
            DateTimeOffset.UtcNow.AddDays(-2);

        var staleQueued = await _dbContext.AnalysisJobs
            .Where(x =>
                x.Status == AnalysisJobStatus.Queued &&
                x.CreatedAt < staleQueuedThreshold)
            .ToListAsync(cancellationToken);

        foreach (var job in stale)
        {
            if (job.CancelRequested)
            {
                job.Status = AnalysisJobStatus.Cancelled;
                job.CompletedAt = DateTimeOffset.UtcNow;
                job.ProgressMessage =
                    "Cancellation completed after the Agent stopped reporting progress.";
                job.Error = null;
                continue;
            }

            job.Status = AnalysisJobStatus.Failed;
            job.Error =
                "The Agent stopped reporting progress for this analysis. The job was marked failed.";
            job.CompletedAt = DateTimeOffset.UtcNow;
            job.ProgressMessage = "Analysis timed out.";
        }

        foreach (var job in staleQueued)
        {
            if (job.CancelRequested)
            {
                job.Status = AnalysisJobStatus.Cancelled;
                job.CompletedAt = DateTimeOffset.UtcNow;
                job.ProgressMessage =
                    "Cancelled before an Agent claimed the job.";
                job.Error = null;
                continue;
            }

            job.Status = AnalysisJobStatus.Failed;
            job.Error =
                "No Windows Agent claimed the analysis job within two days.";
            job.CompletedAt = DateTimeOffset.UtcNow;
        }

        if (stale.Count > 0 || staleQueued.Count > 0)
        {
            await _dbContext.SaveChangesAsync(cancellationToken);
        }
    }

    private AnalysisResultPayload ParseAndSanitizeResult(
        AgentAnalysisCompleteRequest request)
    {
        if (request.Result.ValueKind != JsonValueKind.Object)
        {
            throw new AnalysisValidationException(
                "The analysis result must be a JSON object.");
        }

        var raw = request.Result.GetRawText();

        if (System.Text.Encoding.UTF8.GetByteCount(raw) >
            _options.MaxAnalysisResultBytes * 2L)
        {
            throw new AnalysisValidationException(
                "The analysis result payload is too large.");
        }

        AnalysisResultPayload? incoming;

        try
        {
            incoming = JsonSerializer.Deserialize<AnalysisResultPayload>(
                raw,
                JsonOptions);
        }
        catch (JsonException)
        {
            throw new AnalysisValidationException(
                "The analysis result payload is not valid JSON for the expected contract.");
        }

        if (incoming == null)
        {
            throw new AnalysisValidationException(
                "The analysis result payload could not be read.");
        }

        var sanitized = new AnalysisResultPayload
        {
            AnalysisVersion = 1,
            Engine = "suricata",
            EngineVersion = Truncate(request.EngineVersion, 50),
            SourceFile = SanitizeFile(incoming.SourceFile),
            Capture = SanitizeCapture(incoming.Capture),
            Summary = SanitizeSummary(incoming.Summary)
        };

        var findings = new List<AnalysisFindingDto>();

        foreach (var finding in (incoming.Findings ?? new()).Take(500))
        {
            if (finding == null ||
                string.IsNullOrWhiteSpace(finding.Signature))
            {
                continue;
            }

            findings.Add(new AnalysisFindingDto
            {
                Signature = Truncate(finding.Signature, 500),
                SignatureId = finding.SignatureId is > 0
                    ? finding.SignatureId
                    : null,
                Severity = finding.Severity is >= 1 and <= 4
                    ? finding.Severity
                    : 3,
                Category = Truncate(finding.Category, 200),
                Action = Truncate(finding.Action, 50),
                Protocol = Truncate(finding.Protocol, 30),
                SourceIp = NormalizeIp(finding.SourceIp),
                SourcePort = NormalizePort(finding.SourcePort),
                DestinationIp = NormalizeIp(finding.DestinationIp),
                DestinationPort = NormalizePort(finding.DestinationPort),
                Timestamp = NormalizeTimestamp(finding.Timestamp)
            });
        }

        sanitized.Findings = findings;

        sanitized.TopTalkers = (incoming.TopTalkers ?? new())
            .Take(20)
            .Select(item => new AnalysisTopTalkerDto
            {
                Ip = NormalizeIp(item?.Ip),
                Bytes = Math.Clamp(item?.Bytes ?? 0, 0, long.MaxValue),
                Packets = Math.Clamp(item?.Packets ?? 0, 0, long.MaxValue),
                Direction = string.Equals(
                        item?.Direction,
                        "destination",
                        StringComparison.OrdinalIgnoreCase)
                    ? "destination"
                    : "source"
            })
            .Where(item => item.Ip != null)
            .ToList();

        sanitized.DnsQueries = SanitizeNames(incoming.DnsQueries);
        sanitized.HttpHosts = SanitizeNames(incoming.HttpHosts);
        sanitized.TlsServerNames = SanitizeNames(incoming.TlsServerNames);

        sanitized.Notes = (incoming.Notes ?? new())
            .Where(note => !string.IsNullOrWhiteSpace(note))
            .Take(10)
            .Select(note => Truncate(note, 500)!)
            .ToList();

        return sanitized;
    }

    private static AnalysisFileInfo? SanitizeFile(
        AnalysisFileInfo? file)
    {
        if (file == null)
        {
            return null;
        }

        return new AnalysisFileInfo
        {
            Name = Truncate(file.Name, 255),
            SizeBytes = file.SizeBytes is >= 0 ? file.SizeBytes : null,
            Sha256 = file.Sha256 is { Length: 64 } &&
                     file.Sha256.All(IsHex)
                ? file.Sha256.ToLowerInvariant()
                : null
        };
    }

    private static AnalysisCaptureInfo? SanitizeCapture(
        AnalysisCaptureInfo? capture)
    {
        if (capture == null)
        {
            return null;
        }

        return new AnalysisCaptureInfo
        {
            FirstEventAtUtc = NormalizeTimestamp(capture.FirstEventAtUtc),
            LastEventAtUtc = NormalizeTimestamp(capture.LastEventAtUtc),
            DurationSeconds = capture.DurationSeconds is >= 0 and <= 31_536_000
                ? capture.DurationSeconds
                : null,
            PacketsAnalyzed = Math.Clamp(
                capture.PacketsAnalyzed ?? 0,
                0,
                long.MaxValue),
            BytesAnalyzed = Math.Clamp(
                capture.BytesAnalyzed ?? 0,
                0,
                long.MaxValue)
        };
    }

    private static AnalysisTrafficSummary? SanitizeSummary(
        AnalysisTrafficSummary? summary)
    {
        if (summary == null)
        {
            return null;
        }

        return new AnalysisTrafficSummary
        {
            FlowCount = Math.Max(0, summary.FlowCount),
            DnsCount = Math.Max(0, summary.DnsCount),
            HttpCount = Math.Max(0, summary.HttpCount),
            TlsCount = Math.Max(0, summary.TlsCount),
            AlertCount = Math.Max(0, summary.AlertCount),
            UniqueSourceIpCount = Math.Max(0, summary.UniqueSourceIpCount),
            UniqueDestinationIpCount =
                Math.Max(0, summary.UniqueDestinationIpCount)
        };
    }

    private static List<AnalysisNameCountDto> SanitizeNames(
        List<AnalysisNameCountDto>? names)
    {
        var results = new List<AnalysisNameCountDto>();

        foreach (var item in (names ?? new()).Take(50))
        {
            var name = SanitizeName(item?.Name);

            if (name == null)
            {
                continue;
            }

            results.Add(new AnalysisNameCountDto
            {
                Name = name,
                Count = Math.Clamp(item?.Count ?? 0, 0, long.MaxValue)
            });
        }

        return results;
    }

    private static string? SanitizeName(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        var trimmed = value.Trim();

        if (trimmed.Length > 253 ||
            trimmed.Any(character =>
                char.IsControl(character) ||
                char.IsWhiteSpace(character)))
        {
            return null;
        }

        return trimmed;
    }

    private static string? NormalizeIp(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        return IPAddress.TryParse(value.Trim(), out var address)
            ? address.ToString()
            : null;
    }

    private static int? NormalizePort(int? port) =>
        port is >= 0 and <= 65535 ? port : null;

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

    private static bool IsHex(char character) =>
        character is >= '0' and <= '9' or
            >= 'a' and <= 'f' or
            >= 'A' and <= 'F';

    private static AnalysisJobResponse Map(
        AnalysisJob job,
        CaptureArtifact? artifact,
        AnalysisResult? result,
        bool includeResult)
    {
        JsonElement? resultElement = null;

        if (includeResult &&
            result != null &&
            !string.IsNullOrWhiteSpace(result.ResultJson))
        {
            try
            {
                using var document = JsonDocument.Parse(result.ResultJson);
                resultElement = document.RootElement.Clone();
            }
            catch (JsonException)
            {
                resultElement = null;
            }
        }

        return new AnalysisJobResponse
        {
            Id = job.Id,
            ArtifactId = job.ArtifactId,
            FileName = artifact?.OriginalFileName,
            FileSizeBytes = artifact?.SizeBytes,
            Sha256 = artifact?.Sha256,
            Status = job.Status,
            ProgressMessage = job.ProgressMessage,
            Error = job.Error,
            Engine = job.Engine,
            EngineVersion = job.EngineVersion,
            CancelRequested = job.CancelRequested,
            IsActive = job.Status is AnalysisJobStatus.Queued or
                AnalysisJobStatus.Pending or
                AnalysisJobStatus.Processing,
            CanCancel = (job.Status is AnalysisJobStatus.Queued or
                AnalysisJobStatus.Pending or
                AnalysisJobStatus.Processing) &&
                !job.CancelRequested,
            CreatedAt = job.CreatedAt,
            StartedAt = job.StartedAt,
            CompletedAt = job.CompletedAt,
            AlertCount = result?.AlertCount,
            HighCount = result?.HighCount,
            MediumCount = result?.MediumCount,
            LowCount = result?.LowCount,
            Result = resultElement
        };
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
}
