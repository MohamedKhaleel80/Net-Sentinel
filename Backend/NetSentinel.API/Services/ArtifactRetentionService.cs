using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using NetSentinel.API.Data;
using NetSentinel.API.Models.Entities;
using NetSentinel.API.Models.Settings;
using NetSentinel.API.Services.Artifacts;
using NetSentinel.API.Services.Interfaces;

namespace NetSentinel.API.Services;

/// <summary>
/// Marks abandoned Agent jobs as failed and removes expired capture artifacts.
/// Runs in the backend so cleanup never depends on the mobile client.
/// </summary>
public sealed class ArtifactRetentionService : BackgroundService
{
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly ArtifactStorageOptions _options;
    private readonly ILogger<ArtifactRetentionService> _logger;

    public ArtifactRetentionService(
        IServiceScopeFactory scopeFactory,
        IOptions<ArtifactStorageOptions> options,
        ILogger<ArtifactRetentionService> logger)
    {
        _scopeFactory = scopeFactory;
        _options = options.Value;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(
        CancellationToken stoppingToken)
    {
        try
        {
            await Task.Delay(TimeSpan.FromMinutes(1), stoppingToken);
        }
        catch (OperationCanceledException)
        {
            return;
        }

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await RunOnceAsync(stoppingToken);
            }
            catch (OperationCanceledException)
                when (stoppingToken.IsCancellationRequested)
            {
                return;
            }
            catch (Exception exception)
            {
                _logger.LogError(
                    exception,
                    "Capture artifact maintenance failed. The next cycle will retry.");
            }

            try
            {
                await Task.Delay(
                    TimeSpan.FromMinutes(30),
                    stoppingToken);
            }
            catch (OperationCanceledException)
            {
                return;
            }
        }
    }

    private async Task RunOnceAsync(CancellationToken cancellationToken)
    {
        using var scope = _scopeFactory.CreateScope();

        var captureService =
            scope.ServiceProvider.GetRequiredService<ICaptureService>();
        var analysisService =
            scope.ServiceProvider.GetRequiredService<IAnalysisService>();
        var dbContext =
            scope.ServiceProvider.GetRequiredService<NetSentinelDbContext>();
        var storage =
            scope.ServiceProvider.GetRequiredService<ArtifactStorage>();

        await captureService.CleanupStaleJobsAsync(cancellationToken);
        await analysisService.CleanupStaleJobsAsync(cancellationToken);

        CleanupTemporaryFiles(storage.RootPath);

        if (_options.RetentionDays <= 0)
        {
            return;
        }

        var cutoff = DateTimeOffset.UtcNow.AddDays(
            -_options.RetentionDays);

        var expired = await dbContext.CaptureArtifacts
            .Where(x => x.CreatedAt < cutoff)
            .ToListAsync(cancellationToken);

        if (expired.Count == 0)
        {
            return;
        }

        var expiredIds = expired.Select(x => x.Id).ToList();

        var activeJobs = await dbContext.AnalysisJobs
            .Where(x =>
                expiredIds.Contains(x.ArtifactId) &&
                (x.Status == AnalysisJobStatus.Queued ||
                 x.Status == AnalysisJobStatus.Pending ||
                 x.Status == AnalysisJobStatus.Processing))
            .Select(x => x.ArtifactId)
            .Distinct()
            .ToListAsync(cancellationToken);

        var activeIds = activeJobs.ToHashSet();
        var deletedFiles = new List<string>();
        var removed = new List<CaptureArtifact>();

        foreach (var artifact in expired)
        {
            if (activeIds.Contains(artifact.Id))
            {
                continue;
            }

            deletedFiles.Add(artifact.RelativePath);
            removed.Add(artifact);
        }

        if (removed.Count == 0)
        {
            return;
        }

        var removedIds = removed.Select(x => x.Id).ToList();

        var jobs = await dbContext.AnalysisJobs
            .Where(x => removedIds.Contains(x.ArtifactId))
            .ToListAsync(cancellationToken);

        var jobIds = jobs.Select(x => x.Id).ToList();

        var results = await dbContext.AnalysisResults
            .Where(x => jobIds.Contains(x.AnalysisJobId))
            .ToListAsync(cancellationToken);

        dbContext.AnalysisResults.RemoveRange(results);
        dbContext.AnalysisJobs.RemoveRange(jobs);

        var captureJobs = await dbContext.CaptureJobs
            .Where(x =>
                x.ArtifactId != null &&
                removedIds.Contains(x.ArtifactId.Value))
            .ToListAsync(cancellationToken);

        foreach (var captureJob in captureJobs)
        {
            captureJob.ArtifactId = null;
        }

        dbContext.CaptureArtifacts.RemoveRange(removed);
        await dbContext.SaveChangesAsync(cancellationToken);

        foreach (var relativePath in deletedFiles)
        {
            storage.DeleteFile(relativePath);
        }

        _logger.LogInformation(
            "Retention removed {Count} capture artifacts older than {Days} days and their offline analysis history.",
            removed.Count,
            _options.RetentionDays);
    }

    private void CleanupTemporaryFiles(string rootPath)
    {
        try
        {
            var tempDirectory = Path.Combine(rootPath, "temp");

            if (!Directory.Exists(tempDirectory))
            {
                return;
            }

            var cutoff = DateTime.UtcNow.AddDays(-1);

            foreach (var file in Directory.EnumerateFiles(tempDirectory))
            {
                var info = new FileInfo(file);

                if (info.LastWriteTimeUtc < cutoff)
                {
                    info.Delete();
                }
            }
        }
        catch (Exception exception)
        {
            _logger.LogWarning(
                exception,
                "Temporary artifact cleanup encountered an error.");
        }
    }
}
