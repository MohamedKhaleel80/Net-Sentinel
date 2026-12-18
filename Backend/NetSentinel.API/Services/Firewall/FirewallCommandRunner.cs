namespace NetSentinel.API.Services.Firewall;

public sealed record FirewallCommandResult(
    int ExitCode,
    string StandardOutput,
    string StandardError,
    bool TimedOut,
    string? StartError)
{
    public bool Started => StartError is null && !TimedOut;

    public bool Succeeded => Started && ExitCode == 0;
}

public interface IFirewallCommandRunner
{
    Task<FirewallCommandResult> RunAsync(
        string fileName,
        IReadOnlyList<string> arguments,
        TimeSpan timeout,
        CancellationToken cancellationToken = default);
}

/// <summary>
/// Executes OS firewall tools without a shell. Arguments are passed through
/// ProcessStartInfo.ArgumentList, so user-controlled IP text never becomes
/// part of a command line or shell script.
/// </summary>
public sealed class ProcessFirewallCommandRunner : IFirewallCommandRunner
{
    public async Task<FirewallCommandResult> RunAsync(
        string fileName,
        IReadOnlyList<string> arguments,
        TimeSpan timeout,
        CancellationToken cancellationToken = default)
    {
        var startInfo = new System.Diagnostics.ProcessStartInfo
        {
            FileName = fileName,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };

        foreach (var argument in arguments)
        {
            startInfo.ArgumentList.Add(argument);
        }

        using var process = new System.Diagnostics.Process
        {
            StartInfo = startInfo
        };

        try
        {
            if (!process.Start())
            {
                return new FirewallCommandResult(
                    -1,
                    string.Empty,
                    string.Empty,
                    TimedOut: false,
                    StartError: $"Unable to start {fileName}.");
            }
        }
        catch (Exception ex)
        {
            return new FirewallCommandResult(
                -1,
                string.Empty,
                string.Empty,
                TimedOut: false,
                StartError: ex.Message);
        }

        var stdoutTask = process.StandardOutput.ReadToEndAsync(cancellationToken);
        var stderrTask = process.StandardError.ReadToEndAsync(cancellationToken);

        using var timeoutCts =
            CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(timeout);

        try
        {
            await process.WaitForExitAsync(timeoutCts.Token);
        }
        catch (OperationCanceledException)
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
                // The process may have exited between the check and Kill.
            }

            return new FirewallCommandResult(
                -1,
                string.Empty,
                string.Empty,
                TimedOut: true,
                StartError: null);
        }

        var stdout = await stdoutTask;
        var stderr = await stderrTask;

        return new FirewallCommandResult(
            process.ExitCode,
            stdout,
            stderr,
            TimedOut: false,
            StartError: null);
    }
}
