using System.Globalization;
using System.Security.Cryptography;
using NetSentinel.WindowsAgent.Configuration;
using NetSentinel.WindowsAgent.Delivery;
using NetSentinel.WindowsAgent.Engine;

namespace NetSentinel.WindowsAgent.Analysis;

/// <summary>
/// Claims offline analysis jobs, downloads the PCAP through authenticated
/// backend endpoints, runs Suricata against an isolated log directory, parses
/// EVE JSON into a payload-free contract and uploads the result. Historical
/// findings are never written to the live alert pipeline.
/// </summary>
public sealed class OfflineAnalysisWorkerService : BackgroundService
{
    private readonly AgentOptions _options;
    private readonly AgentRuntimePaths _paths;
    private readonly BackendClient _backend;
    private readonly SuricataProcessManager _suricata;
    private readonly EveOfflineAnalyzer _analyzer;
    private readonly SuricataOfflineRunner _runner;
    private readonly ILogger<OfflineAnalysisWorkerService> _logger;

    private DateTimeOffset _lastClaimLogAt = DateTimeOffset.MinValue;

    public OfflineAnalysisWorkerService(
        IOptions<AgentOptions> options,
        AgentRuntimePaths paths,
        BackendClient backend,
        SuricataProcessManager suricata,
        EveOfflineAnalyzer analyzer,
        SuricataOfflineRunner runner,
        ILogger<OfflineAnalysisWorkerService> logger)
    {
        _options = options.Value;
        _paths = paths;
        _backend = backend;
        _suricata = suricata;
        _analyzer = analyzer;
        _runner = runner;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(
        CancellationToken stoppingToken)
    {
        if (!_options.OfflineAnalysis.Enabled)
        {
            _logger.LogInformation(
                "Offline analysis is disabled by Agent:OfflineAnalysis:Enabled.");
            return;
        }

        _logger.LogInformation(
            "Offline analysis worker started. PollInterval={PollInterval}s, WorkDirectory={Directory}.",
            _options.OfflineAnalysis.PollIntervalSeconds,
            _paths.AnalysisWorkDirectory);

        CleanupWorkDirectories();

        while (!stoppingToken.IsCancellationRequested)
        {
            BackendCallResult<AgentAnalysisJob> claim;

            try
            {
                claim = await _backend.ClaimAnalysisJobAsync(
                    _options.SensorId,
                    stoppingToken);
            }
            catch (OperationCanceledException)
                when (stoppingToken.IsCancellationRequested)
            {
                return;
            }
            catch (Exception exception)
            {
                LogThrottled(
                    exception,
                    "Analysis job claim failed. The worker will retry.");
                await DelayAsync(stoppingToken);
                continue;
            }

            if (!claim.IsSuccess)
            {
                LogThrottled(
                    null,
                    "Analysis job claim was rejected: {Message}",
                    claim.Message);
                await DelayAsync(stoppingToken);
                continue;
            }

            if (claim.Response == null)
            {
                await DelayAsync(stoppingToken);
                continue;
            }

            await ExecuteJobAsync(claim.Response, stoppingToken);
            CleanupWorkDirectories();
        }
    }

    private async Task ExecuteJobAsync(
        AgentAnalysisJob job,
        CancellationToken stoppingToken)
    {
        var jobDirectory = Path.Combine(
            _paths.AnalysisWorkDirectory,
            job.Id.ToString("N"));

        var inputDirectory = Path.Combine(jobDirectory, "input");
        var outputDirectory = Path.Combine(jobDirectory, "output");
        var inputFileName = SanitizeInputFileName(job.FileName);
        var inputPath = Path.Combine(inputDirectory, inputFileName);
        var resultSourceName = string.IsNullOrWhiteSpace(job.FileName)
            ? inputFileName
            : job.FileName;

        try
        {
            Directory.CreateDirectory(inputDirectory);
            Directory.CreateDirectory(outputDirectory);

            if (await ReportProgressAsync(
                    job,
                    "Downloading the capture file.",
                    stoppingToken))
            {
                await ReportCancelledAsync(
                    job,
                    "Cancellation requested before the download started.");
                return;
            }

            var download = await _backend.DownloadAnalysisSourceAsync(
                _options.SensorId,
                job.Id,
                inputPath,
                stoppingToken);

            if (!download.IsSuccess)
            {
                await FailAsync(
                    job,
                    "The capture file could not be downloaded: " +
                    download.Message);
                return;
            }

            var size = new FileInfo(inputPath).Length;

            if (size <= 0)
            {
                await FailAsync(
                    job,
                    "The downloaded capture file is empty.");
                return;
            }

            if (job.SizeBytes > 0 && size != job.SizeBytes)
            {
                await FailAsync(
                    job,
                    $"The downloaded capture size {size} does not match the stored size {job.SizeBytes}.");
                return;
            }

            var sha256 = await ComputeSha256Async(
                inputPath,
                stoppingToken);

            if (!string.IsNullOrWhiteSpace(job.Sha256) &&
                !string.Equals(
                    sha256,
                    job.Sha256,
                    StringComparison.OrdinalIgnoreCase))
            {
                await FailAsync(
                    job,
                    "The downloaded capture SHA-256 does not match the stored artifact.");
                return;
            }

            if (await ReportProgressAsync(
                    job,
                    "Preparing the offline Suricata run.",
                    stoppingToken))
            {
                await ReportCancelledAsync(
                    job,
                    "Cancellation requested before Suricata started.");
                return;
            }

            var executable = _suricata.ResolveExecutable();

            if (string.IsNullOrWhiteSpace(executable))
            {
                await FailAsync(
                    job,
                    "The Suricata executable could not be resolved.");
                return;
            }

            if (!File.Exists(_paths.SuricataConfigPath))
            {
                await FailAsync(
                    job,
                    "The Suricata configuration file was not found at the configured path.");
                return;
            }

            var engineVersion = await _suricata.GetVersionAsync(
                stoppingToken);

            if (await ReportProgressAsync(
                    job,
                    "Running Suricata offline analysis.",
                    stoppingToken))
            {
                await ReportCancelledAsync(
                    job,
                    "Cancellation requested before Suricata started.");
                return;
            }

            using var runSource =
                CancellationTokenSource.CreateLinkedTokenSource(
                    stoppingToken);

            var cancelPoller = PollCancellationAsync(
                job,
                runSource,
                stoppingToken);

            OfflineSuricataResult run;

            try
            {
                run = await _runner.RunAsync(
                    executable,
                    _paths.SuricataConfigPath,
                    inputPath,
                    outputDirectory,
                    TimeSpan.FromSeconds(
                        Math.Clamp(
                            _options.OfflineAnalysis.TimeoutSeconds,
                            30,
                            3600)),
                    runSource.Token);
            }
            catch (OperationCanceledException)
                when (!stoppingToken.IsCancellationRequested)
            {
                await ReportCancelledAsync(
                    job,
                    "Suricata was stopped because the operator requested cancellation.");
                return;
            }
            finally
            {
                runSource.Cancel();

                try
                {
                    await cancelPoller;
                }
                catch (OperationCanceledException)
                {
                    // Expected when the run finishes.
                }
            }

            if (!run.Success)
            {
                await FailAsync(
                    job,
                    run.Message);
                return;
            }

            if (await ReportProgressAsync(
                    job,
                    "Parsing EVE JSON into the analysis result.",
                    stoppingToken))
            {
                await ReportCancelledAsync(
                    job,
                    "Cancellation was accepted before the result was stored.");
                return;
            }

            var evePath = Path.Combine(outputDirectory, "eve.json");

            var result = _analyzer.Analyze(
                evePath,
                resultSourceName,
                size,
                sha256,
                engineVersion,
                new EveAnalysisOptions
                {
                    MaxFindings = Math.Clamp(
                        _options.OfflineAnalysis.MaxFindings,
                        1,
                        5000),
                    MaxEveBytes = Math.Max(
                        1024 * 1024,
                        _options.OfflineAnalysis.MaxEveBytes)
                });

            var complete = await _backend.CompleteAnalysisAsync(
                _options.SensorId,
                job.Id,
                engineVersion ?? string.Empty,
                result,
                stoppingToken);

            if (!complete.IsSuccess)
            {
                if (complete.StatusCode == 409)
                {
                    // The backend already reached a terminal state. If the
                    // operator cancelled first, the job is Cancelled; if the
                    // result was already stored, it is Completed. Never turn
                    // that into Failed.
                    _logger.LogInformation(
                        "Analysis job {JobId} completion was rejected because the job is already terminal: {Message}",
                        job.Id,
                        complete.Message);
                    return;
                }

                _logger.LogWarning(
                    "Analysis job {JobId} result upload failed: {Message}",
                    job.Id,
                    complete.Message);

                await FailAsync(
                    job,
                    "The analysis result could not be stored by the backend: " +
                    complete.Message);
                return;
            }

            _logger.LogInformation(
                "Analysis job {JobId} completed: {Findings} findings from {Flows} flows.",
                job.Id,
                result.Findings.Count,
                result.Summary?.FlowCount ?? 0);
        }
        catch (OperationCanceledException)
            when (stoppingToken.IsCancellationRequested)
        {
            _logger.LogWarning(
                "Analysis job {JobId} was interrupted by Agent shutdown.",
                job.Id);
        }
        catch (Exception exception)
        {
            _logger.LogError(
                exception,
                "Analysis job {JobId} failed unexpectedly.",
                job.Id);

            await FailAsync(
                job,
                "The analysis failed unexpectedly: " +
                exception.Message);
        }
        finally
        {
            TryDeleteDirectory(jobDirectory);
        }
    }

    private async Task PollCancellationAsync(
        AgentAnalysisJob job,
        CancellationTokenSource runSource,
        CancellationToken stoppingToken)
    {
        while (!runSource.IsCancellationRequested &&
               !stoppingToken.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(
                    TimeSpan.FromSeconds(5),
                    runSource.Token);
            }
            catch (OperationCanceledException)
            {
                return;
            }

            try
            {
                var response = await _backend.ReportAnalysisProgressAsync(
                    _options.SensorId,
                    job.Id,
                    "Suricata is analyzing the capture file.",
                    runSource.Token);

                if (response.IsSuccess &&
                    response.Response?.CancelRequested == true)
                {
                    runSource.Cancel();
                    return;
                }
            }
            catch (OperationCanceledException)
            {
                return;
            }
            catch (Exception exception)
            {
                _logger.LogDebug(
                    exception,
                    "Analysis progress report failed for job {JobId}.",
                    job.Id);
            }
        }
    }

    private async Task<bool> ReportProgressAsync(
        AgentAnalysisJob job,
        string message,
        CancellationToken cancellationToken)
    {
        var response = await _backend.ReportAnalysisProgressAsync(
            _options.SensorId,
            job.Id,
            message,
            cancellationToken);

        if (!response.IsSuccess)
        {
            _logger.LogDebug(
                "Analysis progress could not be reported for job {JobId}: {Message}",
                job.Id,
                response.Message);

            return false;
        }

        return response.Response?.CancelRequested == true;
    }

    private async Task ReportCancelledAsync(
        AgentAnalysisJob job,
        string reason)
    {
        try
        {
            var response = await _backend.CancelAnalysisAsync(
                _options.SensorId,
                job.Id,
                reason,
                CancellationToken.None);

            if (response.IsSuccess)
            {
                _logger.LogInformation(
                    "Analysis job {JobId} was stopped and reported as cancelled.",
                    job.Id);
                return;
            }

            if (response.StatusCode == 409)
            {
                _logger.LogInformation(
                    "Analysis job {JobId} was already terminal when cancellation was reported: {Message}",
                    job.Id,
                    response.Message);
                return;
            }

            _logger.LogWarning(
                "Analysis cancellation could not be reported for job {JobId}: {Message}",
                job.Id,
                response.Message);
        }
        catch (Exception exception)
        {
            _logger.LogWarning(
                exception,
                "Analysis cancellation could not be reported for job {JobId}.",
                job.Id);
        }
    }

    private async Task FailAsync(
        AgentAnalysisJob job,
        string error)
    {
        try
        {
            await _backend.FailAnalysisAsync(
                _options.SensorId,
                job.Id,
                error,
                CancellationToken.None);
        }
        catch (Exception exception)
        {
            _logger.LogWarning(
                exception,
                "Analysis failure could not be reported for job {JobId}.",
                job.Id);
        }
    }

    private async Task DelayAsync(CancellationToken cancellationToken)
    {
        try
        {
            await Task.Delay(
                TimeSpan.FromSeconds(
                    Math.Clamp(
                        _options.OfflineAnalysis.PollIntervalSeconds,
                        2,
                        60)),
                cancellationToken);
        }
        catch (OperationCanceledException)
        {
            // Shutdown.
        }
    }

    private static string SanitizeInputFileName(string? fileName)
    {
        var candidate = Path.GetFileName(fileName ?? string.Empty);
        var extension = Path.GetExtension(candidate)
            .ToLowerInvariant();

        if (extension is not ".pcap" and not ".pcapng")
        {
            extension = ".pcap";
        }

        var stem = new string(
            Path.GetFileNameWithoutExtension(candidate)
                .Where(char.IsLetterOrDigit)
                .Take(80)
                .ToArray());

        return (string.IsNullOrWhiteSpace(stem)
                ? "capture"
                : stem) +
               extension;
    }

    private static async Task<string> ComputeSha256Async(
        string path,
        CancellationToken cancellationToken)
    {
        await using var stream = new FileStream(
            path,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read,
            64 * 1024,
            FileOptions.Asynchronous |
            FileOptions.SequentialScan);

        var hash = await SHA256.HashDataAsync(
            stream,
            cancellationToken);

        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    private void CleanupWorkDirectories()
    {
        try
        {
            if (!Directory.Exists(_paths.AnalysisWorkDirectory))
            {
                return;
            }

            var cutoff = DateTime.UtcNow.AddHours(
                -Math.Clamp(
                    _options.OfflineAnalysis.RetentionHours,
                    1,
                    720));

            foreach (var directory in Directory.EnumerateDirectories(
                _paths.AnalysisWorkDirectory))
            {
                var info = new DirectoryInfo(directory);

                if (info.LastWriteTimeUtc < cutoff)
                {
                    TryDeleteDirectory(directory);
                }
            }
        }
        catch (Exception exception)
        {
            _logger.LogDebug(
                exception,
                "Analysis work directory cleanup encountered an error.");
        }
    }

    private static void TryDeleteDirectory(string directory)
    {
        try
        {
            if (Directory.Exists(directory))
            {
                Directory.Delete(directory, recursive: true);
            }
        }
        catch
        {
            // Best effort.
        }
    }

    private void LogThrottled(
        Exception? exception,
        string message,
        params object[] args)
    {
        var now = DateTimeOffset.UtcNow;

        if (now - _lastClaimLogAt < TimeSpan.FromMinutes(1))
        {
            return;
        }

        _lastClaimLogAt = now;

        if (exception == null)
        {
            _logger.LogWarning(message, args);
        }
        else
        {
            _logger.LogWarning(exception, message, args);
        }
    }
}
