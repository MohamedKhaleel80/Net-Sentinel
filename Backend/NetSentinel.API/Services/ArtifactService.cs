using System.Globalization;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using NetSentinel.API.Data;
using NetSentinel.API.DTOs.Analysis;
using NetSentinel.API.DTOs.Common;
using NetSentinel.API.Models.Entities;
using NetSentinel.API.Models.Enums;
using NetSentinel.API.Models.Settings;
using NetSentinel.API.Services.Artifacts;
using NetSentinel.API.Services.Interfaces;

namespace NetSentinel.API.Services;

/// <summary>
/// Owns uploaded PCAP/PCAPNG artifacts, per-user quotas and the read model that
/// joins the latest offline analysis state. Files are stored by
/// <see cref="ArtifactStorage"/> using generated names; uploaded names are for
/// display only.
/// </summary>
public sealed class ArtifactService : IArtifactService
{
    private readonly NetSentinelDbContext _dbContext;
    private readonly ArtifactStorage _storage;
    private readonly ArtifactStorageOptions _options;
    private readonly IAuditLogService _auditLogService;
    private readonly ILogger<ArtifactService> _logger;

    public ArtifactService(
        NetSentinelDbContext dbContext,
        ArtifactStorage storage,
        IOptions<ArtifactStorageOptions> options,
        IAuditLogService auditLogService,
        ILogger<ArtifactService> logger)
    {
        _dbContext = dbContext;
        _storage = storage;
        _options = options.Value;
        _auditLogService = auditLogService;
        _logger = logger;
    }

    public async Task<AnalysisCapabilitiesResponse> GetCapabilitiesAsync(
        CancellationToken cancellationToken = default)
    {
        await Task.CompletedTask;

        return new AnalysisCapabilitiesResponse
        {
            MaxUploadBytes = _options.MaxUploadBytes,
            MaxUserStorageBytes = _options.MaxUserStorageBytes,
            RetentionDays = _options.RetentionDays,
            MaxCaptureDurationSeconds = _options.MaxCaptureDurationSeconds,
            MaxCaptureBytes = _options.MaxCaptureBytes,
            MaxConcurrentCapturesPerSensor =
                _options.MaxConcurrentCapturesPerSensor,
            MaxTransportBytes = AnalysisTransportLimits.MaxMultipartBytes
        };
    }

    public async Task<IReadOnlyList<ArtifactResponse>> GetArtifactsAsync(
        int? userId,
        CancellationToken cancellationToken = default)
    {
        if (!userId.HasValue)
        {
            return Array.Empty<ArtifactResponse>();
        }

        var artifacts = await _dbContext.CaptureArtifacts
            .AsNoTracking()
            .Where(x => x.OwnerUserId == userId.Value)
            .OrderByDescending(x => x.CreatedAt)
            .Take(200)
            .ToListAsync(cancellationToken);

        return await BuildResponsesAsync(artifacts, cancellationToken);
    }

    public async Task<PagedResponse<ArtifactResponse>> GetArtifactsPagedAsync(
        int? userId,
        int page,
        int pageSize,
        string? kind,
        CancellationToken cancellationToken = default)
    {
        page = Math.Max(1, page);
        pageSize = Math.Clamp(pageSize, 1, 100);

        if (!userId.HasValue)
        {
            return new PagedResponse<ArtifactResponse>
            {
                Page = page,
                PageSize = pageSize
            };
        }

        var query = _dbContext.CaptureArtifacts
            .AsNoTracking()
            .Where(x => x.OwnerUserId == userId.Value);

        if (!string.IsNullOrWhiteSpace(kind))
        {
            var normalizedKind = kind.Trim();

            if (!normalizedKind.Equals(
                    "Capture",
                    StringComparison.OrdinalIgnoreCase) &&
                !normalizedKind.Equals(
                    "Upload",
                    StringComparison.OrdinalIgnoreCase))
            {
                throw new AnalysisValidationException(
                    "kind must be Capture or Upload.");
            }

            normalizedKind = normalizedKind.Equals(
                "Capture",
                StringComparison.OrdinalIgnoreCase)
                ? "Capture"
                : "Upload";

            query = query.Where(x => x.Kind == normalizedKind);
        }

        var total = await query.CountAsync(cancellationToken);

        var artifacts = await query
            .OrderByDescending(x => x.CreatedAt)
            .Skip((page - 1) * pageSize)
            .Take(pageSize)
            .ToListAsync(cancellationToken);

        return new PagedResponse<ArtifactResponse>
        {
            Items = await BuildResponsesAsync(
                artifacts,
                cancellationToken),
            Page = page,
            PageSize = pageSize,
            TotalCount = total,
            TotalPages = (int)Math.Ceiling(total / (double)pageSize),
            HasNextPage = page * pageSize < total
        };
    }

    private async Task<IReadOnlyList<ArtifactResponse>> BuildResponsesAsync(
        IReadOnlyList<CaptureArtifact> artifacts,
        CancellationToken cancellationToken)
    {
        if (artifacts.Count == 0)
        {
            return Array.Empty<ArtifactResponse>();
        }

        var ids = artifacts.Select(x => x.Id).ToList();

        var analysisJobs = await _dbContext.AnalysisJobs
            .AsNoTracking()
            .Where(x => ids.Contains(x.ArtifactId))
            .OrderByDescending(x => x.CreatedAt)
            .ToListAsync(cancellationToken);

        var results = await _dbContext.AnalysisResults
            .AsNoTracking()
            .Where(x => analysisJobs
                .Select(job => job.Id)
                .Contains(x.AnalysisJobId))
            .ToListAsync(cancellationToken);

        var jobsByArtifact = analysisJobs
            .GroupBy(x => x.ArtifactId)
            .ToDictionary(
                group => group.Key,
                group => group.First());

        var resultsByJob = results
            .GroupBy(x => x.AnalysisJobId)
            .ToDictionary(
                group => group.Key,
                group => group.First());

        var captureJobs = await _dbContext.CaptureJobs
            .AsNoTracking()
            .Where(x => x.ArtifactId != null &&
                        ids.Contains(x.ArtifactId.Value))
            .ToListAsync(cancellationToken);

        var captureJobByArtifact = captureJobs
            .GroupBy(x => x.ArtifactId!.Value)
            .ToDictionary(
                group => group.Key,
                group => group.First());

        return artifacts
            .Select(artifact =>
            {
                jobsByArtifact.TryGetValue(artifact.Id, out var job);

                AnalysisResult? result = null;

                if (job != null)
                {
                    resultsByJob.TryGetValue(job.Id, out result);
                }

                captureJobByArtifact.TryGetValue(
                    artifact.Id,
                    out var captureJob);

                return Map(artifact, job, result, captureJob?.Id);
            })
            .ToList();
    }

    public async Task<ArtifactResponse?> GetArtifactAsync(
        Guid id,
        int? userId,
        CancellationToken cancellationToken = default)
    {
        var artifact = await FindOwnedArtifactAsync(
            id,
            userId,
            cancellationToken);

        if (artifact == null)
        {
            return null;
        }

        var job = await _dbContext.AnalysisJobs
            .AsNoTracking()
            .Where(x => x.ArtifactId == id)
            .OrderByDescending(x => x.CreatedAt)
            .FirstOrDefaultAsync(cancellationToken);

        AnalysisResult? result = null;

        if (job != null)
        {
            result = await _dbContext.AnalysisResults
                .AsNoTracking()
                .FirstOrDefaultAsync(
                    x => x.AnalysisJobId == job.Id,
                    cancellationToken);
        }

        var captureJob = await _dbContext.CaptureJobs
            .AsNoTracking()
            .FirstOrDefaultAsync(
                x => x.ArtifactId == id,
                cancellationToken);

        return Map(artifact, job, result, captureJob?.Id);
    }

    public async Task<ArtifactResponse> UploadAsync(
        Stream stream,
        string? fileName,
        long? contentLength,
        int? userId,
        string? ipAddress,
        CancellationToken cancellationToken = default)
    {
        if (!userId.HasValue)
        {
            throw new AnalysisValidationException(
                "An authenticated account is required to upload capture files.");
        }

        if (contentLength.HasValue &&
            contentLength.Value > _options.MaxUploadBytes)
        {
            throw new StorageQuotaException(
                $"The file exceeds the configured upload limit of {_options.MaxUploadBytes} bytes.");
        }

        var usedBytes = await _dbContext.CaptureArtifacts
            .AsNoTracking()
            .Where(x => x.OwnerUserId == userId.Value)
            .SumAsync(
                x => (long?)x.SizeBytes,
                cancellationToken) ?? 0L;

        if (usedBytes +
            (contentLength ?? 0) >
            _options.MaxUserStorageBytes)
        {
            throw new StorageQuotaException(
                $"This upload would exceed the per-account storage limit of {_options.MaxUserStorageBytes} bytes.");
        }

        StoredArtifactFile stored;

        try
        {
            stored = await _storage.SaveAsync(
                stream,
                userId.Value,
                fileName,
                Path.GetExtension(fileName),
                _options.MaxUploadBytes,
                cancellationToken);
        }
        catch (ArtifactValidationException exception)
        {
            throw new AnalysisValidationException(exception.Message);
        }

        var artifact = new CaptureArtifact
        {
            Kind = "Upload",
            OriginalFileName = stored.OriginalFileName,
            StoredFileName = stored.StoredFileName,
            RelativePath = stored.RelativePath,
            Sha256 = stored.Sha256,
            SizeBytes = stored.SizeBytes,
            OwnerUserId = userId.Value,
            CreatedAt = DateTimeOffset.UtcNow
        };

        _dbContext.CaptureArtifacts.Add(artifact);

        try
        {
            await _dbContext.SaveChangesAsync(cancellationToken);
        }
        catch
        {
            _storage.DeleteFile(stored.RelativePath);
            throw;
        }

        await _auditLogService.LogAsync(
            userId,
            "UploadCaptureArtifact",
            nameof(CaptureArtifact),
            artifact.Id.ToString("D"),
            $"Uploaded {stored.OriginalFileName} ({stored.SizeBytes} bytes, SHA-256 {stored.Sha256}).",
            ipAddress);

        _logger.LogInformation(
            "User {UserId} uploaded capture artifact {ArtifactId} ({Bytes} bytes).",
            userId,
            artifact.Id,
            artifact.SizeBytes);

        return Map(artifact, null, null, null);
    }

    public async Task<bool> DeleteAsync(
        Guid id,
        int? userId,
        string? ipAddress,
        CancellationToken cancellationToken = default)
    {
        var artifact = await FindOwnedArtifactAsync(
            id,
            userId,
            cancellationToken);

        if (artifact == null)
        {
            return false;
        }

        var activeJob = await _dbContext.AnalysisJobs
            .Where(x =>
                x.ArtifactId == id &&
                (x.Status == AnalysisJobStatus.Queued ||
                 x.Status == AnalysisJobStatus.Pending ||
                 x.Status == AnalysisJobStatus.Processing))
            .FirstOrDefaultAsync(cancellationToken);

        if (activeJob != null)
        {
            throw new AnalysisConflictException(
                "The artifact has an active analysis job. Wait for it to finish or cancel it before deleting.");
        }

        var jobs = await _dbContext.AnalysisJobs
            .Where(x => x.ArtifactId == id)
            .ToListAsync(cancellationToken);

        if (jobs.Count > 0)
        {
            var jobIds = jobs.Select(x => x.Id).ToList();

            var results = await _dbContext.AnalysisResults
                .Where(x => jobIds.Contains(x.AnalysisJobId))
                .ToListAsync(cancellationToken);

            _dbContext.AnalysisResults.RemoveRange(results);
            _dbContext.AnalysisJobs.RemoveRange(jobs);
        }

        var captureJobs = await _dbContext.CaptureJobs
            .Where(x => x.ArtifactId == id)
            .ToListAsync(cancellationToken);

        foreach (var captureJob in captureJobs)
        {
            captureJob.ArtifactId = null;
        }

        _dbContext.CaptureArtifacts.Remove(artifact);
        await _dbContext.SaveChangesAsync(cancellationToken);

        _storage.DeleteFile(artifact.RelativePath);

        await _auditLogService.LogAsync(
            userId,
            "DeleteCaptureArtifact",
            nameof(CaptureArtifact),
            artifact.Id.ToString("D"),
            $"Deleted capture artifact {artifact.OriginalFileName}.",
            ipAddress);

        return true;
    }

    private async Task<CaptureArtifact?> FindOwnedArtifactAsync(
        Guid id,
        int? userId,
        CancellationToken cancellationToken)
    {
        if (!userId.HasValue)
        {
            return null;
        }

        return await _dbContext.CaptureArtifacts
            .AsNoTracking()
            .FirstOrDefaultAsync(
                x => x.Id == id &&
                     x.OwnerUserId == userId.Value,
                cancellationToken);
    }

    public static ArtifactResponse Map(
        CaptureArtifact artifact,
        AnalysisJob? latestJob,
        AnalysisResult? latestResult,
        Guid? captureJobId)
    {
        return new ArtifactResponse
        {
            Id = artifact.Id,
            Kind = artifact.Kind,
            FileName = artifact.OriginalFileName,
            SizeBytes = artifact.SizeBytes,
            Sha256 = artifact.Sha256,
            CreatedAt = artifact.CreatedAt,
            SensorId = artifact.SensorId,
            InterfaceName = artifact.InterfaceName,
            CaptureFilter = artifact.CaptureFilter,
            CaptureStartedAtUtc = artifact.CaptureStartedAtUtc,
            CaptureCompletedAtUtc = artifact.CaptureCompletedAtUtc,
            CaptureJobId = captureJobId,
            LatestAnalysisJobId = latestJob?.Id,
            AnalysisStatus = latestJob?.Status,
            AnalysisError = latestJob?.Error,
            AlertCount = latestResult?.AlertCount,
            HighCount = latestResult?.HighCount,
            MediumCount = latestResult?.MediumCount,
            LowCount = latestResult?.LowCount,
            AnalyzedAtUtc = latestResult?.CreatedAt
        };
    }
}

public sealed class StorageQuotaException : Exception
{
    public StorageQuotaException(string message)
        : base(message)
    {
    }
}
