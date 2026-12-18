using System.Diagnostics;

namespace NetSentinel.WindowsAgent.Analysis;

public sealed record OfflineSuricataResult(
    bool Success,
    string Message,
    string? OutputTail);

/// <summary>
/// Executes Suricata in offline PCAP mode with a fixed argument list and an
/// isolated log directory. No shell, no live interface and no service control
/// are used.
/// </summary>
public sealed class SuricataOfflineRunner
{
    private readonly ILogger<SuricataOfflineRunner> _logger;

    public SuricataOfflineRunner(
        ILogger<SuricataOfflineRunner> logger)
    {
        _logger = logger;
    }

    public async Task<OfflineSuricataResult> RunAsync(
        string executable,
        string configPath,
        string pcapPath,
        string outputDirectory,
        TimeSpan timeout,
        CancellationToken cancellationToken)
    {
        Directory.CreateDirectory(outputDirectory);

        var startInfo = new ProcessStartInfo
        {
            FileName = executable,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            WorkingDirectory = Path.GetDirectoryName(executable)
                ?? AppContext.BaseDirectory
        };

        startInfo.ArgumentList.Add("-r");
        startInfo.ArgumentList.Add(pcapPath);
        startInfo.ArgumentList.Add("-c");
        startInfo.ArgumentList.Add(configPath);
        startInfo.ArgumentList.Add("-l");
        startInfo.ArgumentList.Add(outputDirectory);

        using var process = new Process
        {
            StartInfo = startInfo
        };

        using var timeoutSource =
            CancellationTokenSource.CreateLinkedTokenSource(
                cancellationToken);

        timeoutSource.CancelAfter(timeout);

        try
        {
            if (!process.Start())
            {
                return new OfflineSuricataResult(
                    false,
                    "The Suricata process could not be started.",
                    null);
            }

            var outputTask = process.StandardOutput.ReadToEndAsync(
                timeoutSource.Token);
            var errorTask = process.StandardError.ReadToEndAsync(
                timeoutSource.Token);

            await process.WaitForExitAsync(timeoutSource.Token);

            var output = await outputTask;
            var error = await errorTask;

            var combined = string.Join(
                " ",
                new[] { output, error }
                    .Where(value => !string.IsNullOrWhiteSpace(value))
                    .Select(value => value.Trim()));

            var tail = Truncate(combined, 4000);

            if (process.ExitCode == 0)
            {
                _logger.LogInformation(
                    "Offline Suricata finished successfully for {PcapPath}.",
                    pcapPath);

                return new OfflineSuricataResult(
                    true,
                    "Suricata offline analysis finished.",
                    tail);
            }

            _logger.LogWarning(
                "Offline Suricata exited with code {ExitCode}: {Tail}",
                process.ExitCode,
                tail);

            return new OfflineSuricataResult(
                false,
                $"Suricata exited with code {process.ExitCode}. {tail}",
                tail);
        }
        catch (OperationCanceledException)
            when (!cancellationToken.IsCancellationRequested)
        {
            TryKill(process);

            return new OfflineSuricataResult(
                false,
                $"Suricata offline analysis timed out after {timeout.TotalSeconds:0} seconds.",
                null);
        }
        catch (OperationCanceledException)
        {
            TryKill(process);
            throw;
        }
        catch (Exception exception)
        {
            TryKill(process);

            _logger.LogError(
                exception,
                "Suricata offline analysis could not run.");

            return new OfflineSuricataResult(
                false,
                "Suricata offline analysis could not run: " +
                exception.Message,
                null);
        }
    }

    private static void TryKill(Process process)
    {
        try
        {
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
            }
        }
        catch
        {
            // Best effort.
        }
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
            : trimmed[^maxLength..];
    }
}
