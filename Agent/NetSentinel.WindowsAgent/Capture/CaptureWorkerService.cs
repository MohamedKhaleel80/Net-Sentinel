using System.Globalization;
using System.Security.Cryptography;
using NetSentinel.WindowsAgent.Configuration;
using NetSentinel.WindowsAgent.Delivery;
using NetSentinel.WindowsAgent.Network;

namespace NetSentinel.WindowsAgent.Capture;

/// <summary>
/// Claims authorized capture jobs from the backend, validates the requested
/// adapter against a fresh enumeration, captures through Npcap, reports
/// progress and stop requests, then uploads the completed PCAP artifact.
/// </summary>
public sealed class CaptureWorkerService : BackgroundService
{
    private readonly AgentOptions _options;
    private readonly AgentRuntimePaths _paths;
    private readonly BackendClient _backend;
    private readonly NetworkInterfaceManager _interfaces;
    private readonly ILoggerFactory _loggerFactory;
    private readonly ILogger<CaptureWorkerService> _logger;

    private DateTimeOffset _lastClaimLogAt = DateTimeOffset.MinValue;
    private DateTimeOffset _lastFailureLogAt = DateTimeOffset.MinValue;

    public CaptureWorkerService(
        IOptions<AgentOptions> options,
        AgentRuntimePaths paths,
        BackendClient backend,
        NetworkInterfaceManager interfaces,
        ILoggerFactory loggerFactory,
        ILogger<CaptureWorkerService> logger)
    {
        _options = options.Value;
        _paths = paths;
        _backend = backend;
        _interfaces = interfaces;
        _loggerFactory = loggerFactory;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(
        CancellationToken stoppingToken)
    {
        if (!_options.Capture.Enabled)
        {
            _logger.LogInformation(
                "Live capture is disabled by Agent:Capture:Enabled.");
            return;
        }

        _logger.LogInformation(
            "Live capture worker started. PollInterval={PollInterval}s, Directory={Directory}.",
            _options.Capture.PollIntervalSeconds,
            _paths.CaptureDirectory);

        CleanupLocalCaptures();

        while (!stoppingToken.IsCancellationRequested)
        {
            BackendCallResult<AgentCaptureJob> claim;

            try
            {
                claim = await _backend.ClaimCaptureJobAsync(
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
                    ref _lastClaimLogAt,
                    exception,
                    "Capture job claim failed. The worker will retry.");
                await DelayAsync(stoppingToken);
                continue;
            }

            if (!claim.IsSuccess)
            {
                LogThrottled(
                    ref _lastClaimLogAt,
                    null,
                    "Capture job claim was rejected: {Message}",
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
            CleanupLocalCaptures();
        }
    }

    private async Task ExecuteJobAsync(
        AgentCaptureJob job,
        CancellationToken stoppingToken)
    {
        _logger.LogInformation(
            "Capture job {JobId} claimed for interface {InterfaceName} ({InterfaceId}), limit {MaxBytes} bytes / {MaxDuration}s.",
            job.Id,
            job.InterfaceName,
            job.InterfaceId,
            job.MaxBytes,
            job.MaxDurationSeconds);

        var networkInterface = _interfaces
            .GetInterfaces(forceRefresh: true)
            .FirstOrDefault(x =>
                string.Equals(
                    x.Id,
                    job.InterfaceId,
                    StringComparison.OrdinalIgnoreCase) ||
                string.Equals(
                    x.NpcapDeviceName,
                    job.InterfaceId,
                    StringComparison.OrdinalIgnoreCase));

        if (networkInterface == null)
        {
            await FailAsync(
                job,
                "The requested interface is no longer present on this Agent. Refresh the interface list in the app.");
            return;
        }

        if (!networkInterface.IsUp || !networkInterface.SupportsCapture)
        {
            await FailAsync(
                job,
                "The requested interface is not up or does not support capture according to a fresh enumeration.");
            return;
        }

        if (!CaptureFilterValidator.IsValid(job.Filter))
        {
            await FailAsync(
                job,
                "The capture filter is not accepted by the Agent.");
            return;
        }

        Directory.CreateDirectory(_paths.CaptureDirectory);

        var fileName =
            $"capture-{DateTimeOffset.UtcNow:yyyyMMdd-HHmmss}-{job.Id:N}.pcap";

        var outputPath = Path.Combine(
            _paths.CaptureDirectory,
            fileName);

        if (!NpcapApi.TryLoad(out var api, out var npcapError) ||
            api == null)
        {
            await FailAsync(
                job,
                npcapError ?? "Npcap is not available.");
            return;
        }

        var progress = new CaptureProgressState();
        var stopRequested = 0;
        var session = new NpcapCaptureSession(
            api,
            _loggerFactory.CreateLogger<NpcapCaptureSession>());

        using var pollerSource =
            CancellationTokenSource.CreateLinkedTokenSource(
                stoppingToken);

        var poller = PollProgressAsync(
            job,
            progress,
            () => Interlocked.Exchange(ref stopRequested, 1),
            pollerSource.Token);

        NpcapCaptureOutcome outcome;

        try
        {
            outcome = await Task.Run(
                () => session.Run(
                    networkInterface.NpcapDeviceName,
                    outputPath,
                    job.Filter,
                    _options.Capture.Snaplen,
                    _options.Capture.Promiscuous,
                    _options.Capture.ReadTimeoutMilliseconds,
                    job.MaxBytes,
                    job.MaxDurationSeconds,
                    progress,
                    () => Volatile.Read(ref stopRequested) == 1,
                    stoppingToken),
                CancellationToken.None);
        }
        finally
        {
            pollerSource.Cancel();

            try
            {
                await poller;
            }
            catch (OperationCanceledException)
            {
                // Expected when the capture finishes.
            }
        }

        if (!outcome.IsSuccess)
        {
            _logger.LogWarning(
                "Capture job {JobId} failed: {Error}",
                job.Id,
                outcome.Error);

            TryDeleteFile(outputPath);
            await FailAsync(
                job,
                outcome.Error ??
                "The capture did not complete successfully.");
            return;
        }

        _logger.LogInformation(
            "Capture job {JobId} stopped ({Reason}): {Packets} packets, {Bytes} bytes, {Dropped} dropped.",
            job.Id,
            outcome.StopReason,
            outcome.PacketsCaptured,
            outcome.BytesWritten,
            outcome.PacketsDropped);

        if (outcome.StopReason == "agent-shutdown")
        {
            _logger.LogWarning(
                "Capture job {JobId} was interrupted by Agent shutdown. The partial file was kept at {Path} and the job will be expired by the backend.",
                job.Id,
                outputPath);
            return;
        }

        string sha256;

        try
        {
            sha256 = await ComputeSha256Async(
                outputPath,
                stoppingToken);
        }
        catch (Exception exception)
        {
            _logger.LogError(
                exception,
                "Capture job {JobId} could not hash the completed file.",
                job.Id);
            await FailAsync(
                job,
                "The completed capture file could not be hashed: " +
                exception.Message);
            return;
        }

        var upload = await _backend.UploadCaptureArtifactAsync(
            _options.SensorId,
            job.Id,
            outputPath,
            sha256,
            CancellationToken.None);

        if (upload.IsSuccess)
        {
            TryDeleteFile(outputPath);

            _logger.LogInformation(
                "Capture job {JobId} artifact uploaded and local file removed.",
                job.Id);

            return;
        }

        _logger.LogWarning(
            "Capture job {JobId} artifact upload failed: {Message}. The local file was kept at {Path}.",
            job.Id,
            upload.Message,
            outputPath);

        await FailAsync(
            job,
            "The completed capture could not be uploaded to the backend: " +
            upload.Message);
    }

    private async Task PollProgressAsync(
        AgentCaptureJob job,
        CaptureProgressState progress,
        Action requestStop,
        CancellationToken cancellationToken)
    {
        var interval = TimeSpan.FromSeconds(
            Math.Clamp(
                _options.Capture.ProgressIntervalSeconds,
                1,
                30));

        while (!cancellationToken.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(interval, cancellationToken);
            }
            catch (OperationCanceledException)
            {
                return;
            }

            BackendCallResult<AgentCaptureProgressResponse> report;

            try
            {
                report = await _backend.ReportCaptureProgressAsync(
                    _options.SensorId,
                    job.Id,
                    progress.BytesWritten,
                    cancellationToken);
            }
            catch (OperationCanceledException)
            {
                return;
            }
            catch (Exception exception)
            {
                _logger.LogDebug(
                    exception,
                    "Capture progress report failed for job {JobId}.",
                    job.Id);
                continue;
            }

            if (report.IsSuccess &&
                report.Response?.StopRequested == true)
            {
                _logger.LogInformation(
                    "Stop requested by the backend for capture job {JobId}.",
                    job.Id);

                requestStop();
            }
        }
    }

    private async Task FailAsync(
        AgentCaptureJob job,
        string error)
    {
        try
        {
            await _backend.FailCaptureAsync(
                _options.SensorId,
                job.Id,
                error,
                CancellationToken.None);
        }
        catch (Exception exception)
        {
            _logger.LogWarning(
                exception,
                "Capture failure could not be reported for job {JobId}.",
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
                        _options.Capture.PollIntervalSeconds,
                        2,
                        60)),
                cancellationToken);
        }
        catch (OperationCanceledException)
        {
            // Shutdown.
        }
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

    private void CleanupLocalCaptures()
    {
        try
        {
            if (!Directory.Exists(_paths.CaptureDirectory))
            {
                return;
            }

            var cutoff = DateTime.UtcNow.AddHours(
                -Math.Clamp(_options.Capture.RetentionHours, 1, 720));

            foreach (var file in Directory.EnumerateFiles(
                _paths.CaptureDirectory,
                "*.pcap"))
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
            _logger.LogDebug(
                exception,
                "Local capture retention cleanup encountered an error.");
        }
    }

    private static void TryDeleteFile(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch
        {
            // Cleanup is best effort.
        }
    }

    private void LogThrottled(
        ref DateTimeOffset lastLog,
        Exception? exception,
        string message,
        params object[] args)
    {
        var now = DateTimeOffset.UtcNow;

        if (now - lastLog < TimeSpan.FromMinutes(1))
        {
            return;
        }

        lastLog = now;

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
