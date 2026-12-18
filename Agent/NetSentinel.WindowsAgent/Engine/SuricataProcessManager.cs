using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using NetSentinel.WindowsAgent.Configuration;
using NetSentinel.WindowsAgent.Health;
using NetSentinel.WindowsAgent.Network;

namespace NetSentinel.WindowsAgent.Engine;

public sealed record SuricataValidationResult(
    bool IsValid,
    string Message,
    string? OutputTail);

public sealed class SuricataProcessManager : IAsyncDisposable
{
    private readonly AgentOptions _options;
    private readonly AgentState _state;
    private readonly ILogger<SuricataProcessManager> _logger;
    private readonly ConcurrentQueue<string> _recentDiagnostics = new();
    private readonly object _gate = new();

    private Process? _process;
    private bool _stopping;
    private string? _executablePath;
    private string? _version;
    private string? _lastError;
    private DateTimeOffset? _lastErrorAtUtc;
    private DateTimeOffset? _startedAtUtc;
    private string? _activeInterfaceId;
    private string? _activeInterfaceName;
    private int _restartCount;
    private NetworkInterfaceSnapshot? _requestedInterface;

    public SuricataProcessManager(
        IOptions<AgentOptions> options,
        AgentState state,
        ILogger<SuricataProcessManager> logger)
    {
        _options = options.Value;
        _state = state;
        _logger = logger;
    }

    public bool IsRunning
    {
        get
        {
            lock (_gate)
            {
                return _process != null && !_process.HasExited;
            }
        }
    }

    public EngineSnapshot Snapshot
    {
        get
        {
            lock (_gate)
            {
                var status = _process != null && !_process.HasExited
                    ? "Running"
                    : _lastError != null
                        ? "Error"
                        : "Stopped";

                return new EngineSnapshot(
                    status,
                    _version,
                    _process?.Id,
                    _startedAtUtc,
                    _activeInterfaceId,
                    _activeInterfaceName,
                    _lastError == null,
                    _lastError,
                    _lastErrorAtUtc,
                    _restartCount);
            }
        }
    }

    public string? ResolveExecutable()
    {
        lock (_gate)
        {
            if (!string.IsNullOrWhiteSpace(_executablePath) &&
                File.Exists(_executablePath))
            {
                return _executablePath;
            }
        }

        var candidates = new List<string>();

        if (!string.IsNullOrWhiteSpace(_options.Suricata.ExecutablePath))
        {
            candidates.Add(
                PathResolver.Resolve(
                    _options.Suricata.ExecutablePath,
                    AppContext.BaseDirectory));
        }

        candidates.Add(
            Path.Combine(AppContext.BaseDirectory, "suricata.exe"));
        candidates.Add(
            Path.Combine(AppContext.BaseDirectory, "suricata", "suricata.exe"));
        candidates.Add(
            Path.Combine(AppContext.BaseDirectory, "tools", "suricata", "suricata.exe"));
        candidates.Add(@"C:\Program Files\Suricata\suricata.exe");
        candidates.Add(@"C:\Program Files (x86)\Suricata\suricata.exe");

        var path = Environment.GetEnvironmentVariable("PATH");

        if (!string.IsNullOrWhiteSpace(path))
        {
            candidates.AddRange(
                path.Split(
                    Path.PathSeparator,
                    StringSplitOptions.RemoveEmptyEntries)
                .Select(directory => Path.Combine(directory, "suricata.exe")));
        }

        var resolved = candidates
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .FirstOrDefault(File.Exists);

        if (resolved != null)
        {
            lock (_gate)
            {
                _executablePath = resolved;
            }

            _logger.LogInformation(
                "Resolved Suricata executable at {Path}.",
                resolved);
        }
        else
        {
            ReportError(
                "Suricata executable was not found. Install Suricata 8.x for Windows or set Agent:Suricata:ExecutablePath.");
        }

        return resolved;
    }

    public async Task<string?> GetVersionAsync(
        CancellationToken cancellationToken)
    {
        lock (_gate)
        {
            if (!string.IsNullOrWhiteSpace(_version))
            {
                return _version;
            }
        }

        var executable = ResolveExecutable();

        if (executable == null)
        {
            return null;
        }

        var result = await RunProcessAsync(
            executable,
            new[] { "-V" },
            TimeSpan.FromSeconds(30),
            cancellationToken);

        if (result.ExitCode != 0)
        {
            ReportError(
                "Suricata version check failed: " + result.OutputTail);
            return null;
        }

        var versionLine = ParseVersionOutput(result.OutputTail);

        if (versionLine == null)
        {
            ReportError(
                "Suricata -V did not report a recognizable version string.");
            return null;
        }

        lock (_gate)
        {
            _version = versionLine;
        }

        _state.SetEngine(Snapshot);

        _logger.LogInformation(
            "Suricata version: {Version}",
            versionLine);

        return versionLine;
    }

    /// <summary>
    /// Extracts the numeric version from Suricata's -V output. The Windows
    /// console build prints an informational win32-service line before
    /// "This is Suricata version X", so the first line is not reliable.
    /// </summary>
    public static string? ParseVersionOutput(string? output)
    {
        if (string.IsNullOrWhiteSpace(output))
        {
            return null;
        }

        const string marker = "Suricata version";

        foreach (var rawLine in output.Split(
            new[] { '\r', '\n' },
            StringSplitOptions.RemoveEmptyEntries))
        {
            var line = rawLine.Trim();
            var markerIndex = line.IndexOf(
                marker,
                StringComparison.OrdinalIgnoreCase);

            if (markerIndex < 0)
            {
                continue;
            }

            var remainder = line[(markerIndex + marker.Length)..].Trim();

            if (remainder.Length == 0)
            {
                continue;
            }

            var token = remainder
                .Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries)[0]
                .TrimEnd('.', ',', ';', ')');

            if (token.Length > 0 && char.IsDigit(token[0]))
            {
                return token;
            }
        }

        return null;
    }

    public async Task<SuricataValidationResult> ValidateConfigurationAsync(
        CancellationToken cancellationToken)
    {
        var executable = ResolveExecutable();

        if (executable == null)
        {
            return new SuricataValidationResult(
                false,
                "Suricata executable was not found.",
                null);
        }

        var configPath = AgentPathResolver.ResolveAgainstDataRoot(
            _options,
            _options.Suricata.ConfigPath,
            "Agent:Suricata:ConfigPath");

        if (!File.Exists(configPath))
        {
            return new SuricataValidationResult(
                false,
                $"Suricata configuration file was not found at {configPath}.",
                null);
        }

        var logDirectory = PathResolver.EnsureDirectory(
            AgentPathResolver.ResolveAgainstDataRoot(
                _options,
                _options.Suricata.LogDirectory,
                "Agent:Suricata:LogDirectory"));

        var result = await RunProcessAsync(
            executable,
            new[]
            {
                "-T",
                "-c",
                configPath,
                "-l",
                logDirectory
            },
            TimeSpan.FromSeconds(
                Math.Max(15, _options.Suricata.ValidationTimeoutSeconds)),
            cancellationToken);

        if (result.ExitCode == 0)
        {
            _logger.LogInformation(
                "Suricata configuration validation succeeded for {ConfigPath}.",
                configPath);

            return new SuricataValidationResult(
                true,
                "Suricata configuration is valid.",
                result.OutputTail);
        }

        var message =
            $"Suricata configuration validation failed with exit code {result.ExitCode}. {result.OutputTail}";

        ReportError(message);

        return new SuricataValidationResult(
            false,
            message,
            result.OutputTail);
    }

    public async Task<bool> StartAsync(
        NetworkInterfaceSnapshot networkInterface,
        int restartCount,
        CancellationToken cancellationToken)
    {
        lock (_gate)
        {
            if (_process != null && !_process.HasExited)
            {
                return true;
            }
        }

        var executable = ResolveExecutable();

        if (executable == null)
        {
            return false;
        }

        var configPath = AgentPathResolver.ResolveAgainstDataRoot(
            _options,
            _options.Suricata.ConfigPath,
            "Agent:Suricata:ConfigPath");

        if (!File.Exists(configPath))
        {
            ReportError(
                $"Suricata configuration file was not found at {configPath}.");
            return false;
        }

        var logDirectory = PathResolver.EnsureDirectory(
            AgentPathResolver.ResolveAgainstDataRoot(
                _options,
                _options.Suricata.LogDirectory,
                "Agent:Suricata:LogDirectory"));

        var pidPath = AgentPathResolver.ResolveAgainstDataRoot(
            _options,
            _options.Suricata.PidFilePath,
            "Agent:Suricata:PidFilePath");

        TryDeleteStalePidFile(pidPath);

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

        startInfo.ArgumentList.Add("-c");
        startInfo.ArgumentList.Add(configPath);
        startInfo.ArgumentList.Add("-i");
        startInfo.ArgumentList.Add(networkInterface.NpcapDeviceName);
        startInfo.ArgumentList.Add("-l");
        startInfo.ArgumentList.Add(logDirectory);
        startInfo.ArgumentList.Add("--pidfile");
        startInfo.ArgumentList.Add(pidPath);

        Process process;

        try
        {
            _recentDiagnostics.Clear();
            _stopping = false;

            process = new Process
            {
                StartInfo = startInfo,
                EnableRaisingEvents = true
            };

            process.OutputDataReceived += (_, args) =>
            {
                if (args.Data != null)
                {
                    RememberDiagnostic(args.Data);
                    _logger.LogDebug(
                        "suricata stdout: {Line}",
                        args.Data);
                }
            };

            process.ErrorDataReceived += (_, args) =>
            {
                if (args.Data != null)
                {
                    RememberDiagnostic(args.Data);
                    _logger.LogInformation(
                        "suricata: {Line}",
                        args.Data);
                }
            };

            process.Exited += OnProcessExited;

            if (!process.Start())
            {
                ReportError("Suricata process could not be started.");
                process.Dispose();
                return false;
            }

            process.BeginOutputReadLine();
            process.BeginErrorReadLine();

            lock (_gate)
            {
                _process = process;
                _startedAtUtc = DateTimeOffset.UtcNow;
                _activeInterfaceId = networkInterface.NpcapDeviceName;
                _activeInterfaceName = networkInterface.Name;
                _restartCount = restartCount;
                _lastError = null;
                _lastErrorAtUtc = null;
            }

            _state.SetInterface(networkInterface);
            _state.SetEngine(Snapshot);
            _state.ClearError("Suricata");

            _logger.LogInformation(
                "Suricata started with PID {ProcessId} on {Interface} ({Device}).",
                process.Id,
                networkInterface.Name,
                networkInterface.NpcapDeviceName);

            await Task.Delay(
                TimeSpan.FromMilliseconds(1500),
                cancellationToken);

            if (process.HasExited)
            {
                var tail = string.Join(
                    " | ",
                    _recentDiagnostics.TakeLast(8));

                ReportError(
                    $"Suricata exited during startup with code {process.ExitCode}. {tail}");

                lock (_gate)
                {
                    _process = null;
                }

                process.Dispose();
                return false;
            }

            _state.SetEngine(Snapshot);
            return true;
        }
        catch (OperationCanceledException)
            when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            ReportError(
                "Suricata could not be started: " + ex.Message);

            _logger.LogError(
                ex,
                "Suricata could not be started.");

            return false;
        }
    }

    public async Task StopAsync(CancellationToken cancellationToken)
    {
        Process? process;

        lock (_gate)
        {
            process = _process;
            _stopping = true;
        }

        if (process == null)
        {
            _state.SetEngine(new EngineSnapshot(
                "Stopped",
                _version,
                null,
                null,
                null,
                null,
                true,
                null,
                null,
                _restartCount));

            return;
        }

        try
        {
            if (!process.HasExited)
            {
                _logger.LogInformation(
                    "Stopping Suricata PID {ProcessId}.",
                    process.Id);

                // Suricata's Windows console build has no service control
                // channel. CloseMainWindow is attempted first for builds that
                // expose one. If no window exists, waiting the full grace
                // period would only delay shutdown, so the process is stopped
                // immediately and the EVE reader tolerates a partial tail.
                var closeRequested = process.CloseMainWindow();

                if (!closeRequested)
                {
                    _logger.LogInformation(
                        "Suricata has no main window; stopping the console process.");

                    process.Kill(entireProcessTree: true);
                    await process.WaitForExitAsync(cancellationToken);
                }
                else
                {
                    using var grace = CancellationTokenSource.CreateLinkedTokenSource(
                        cancellationToken);

                    grace.CancelAfter(
                        TimeSpan.FromSeconds(
                            Math.Max(2, _options.Suricata.StopGraceSeconds)));

                    try
                    {
                        await process.WaitForExitAsync(grace.Token);
                    }
                    catch (OperationCanceledException)
                        when (!cancellationToken.IsCancellationRequested)
                    {
                        _logger.LogWarning(
                            "Suricata did not stop within the grace period; forcing termination.");

                        process.Kill(entireProcessTree: true);
                        await process.WaitForExitAsync(cancellationToken);
                    }
                }
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(
                ex,
                "Suricata stop encountered an error.");
        }
        finally
        {
            lock (_gate)
            {
                if (ReferenceEquals(_process, process))
                {
                    _process = null;
                }
            }

            process.Dispose();

            _state.SetEngine(new EngineSnapshot(
                "Stopped",
                _version,
                null,
                null,
                null,
                null,
                true,
                null,
                null,
                _restartCount));

            _logger.LogInformation("Suricata stopped.");
        }
    }

    public void RequestInterfaceChange(
        NetworkInterfaceSnapshot networkInterface)
    {
        lock (_gate)
        {
            _requestedInterface = networkInterface;
        }
    }

    public NetworkInterfaceSnapshot? ConsumeInterfaceChange()
    {
        lock (_gate)
        {
            var requested = _requestedInterface;
            _requestedInterface = null;
            return requested;
        }
    }

    public async ValueTask DisposeAsync()
    {
        try
        {
            await StopAsync(CancellationToken.None);
        }
        catch
        {
            // Shutdown must not throw.
        }
    }

    private void OnProcessExited(
        object? sender,
        EventArgs args)
    {
        int? exitCode = null;

        try
        {
            if (sender is Process process)
            {
                exitCode = process.ExitCode;
            }
        }
        catch
        {
            // Exit code is diagnostic only.
        }

        bool intentional;

        lock (_gate)
        {
            intentional = _stopping;

            if (ReferenceEquals(_process, sender as Process))
            {
                _process = null;
            }
        }

        if (intentional)
        {
            return;
        }

        var tail = string.Join(
            " | ",
            _recentDiagnostics.TakeLast(12));

        var message =
            $"Suricata exited unexpectedly with code {exitCode?.ToString(CultureInfo.InvariantCulture) ?? "unknown"}. {tail}";

        ReportError(message);

        _state.SetEngine(new EngineSnapshot(
            "Error",
            _version,
            null,
            null,
            _activeInterfaceId,
            _activeInterfaceName,
            _lastError == null,
            message,
            DateTimeOffset.UtcNow,
            _restartCount));

        _logger.LogError(
            "Suricata exited unexpectedly with code {ExitCode}. {Tail}",
            exitCode,
            tail);
    }

    private void ReportError(string message)
    {
        lock (_gate)
        {
            _lastError = Truncate(message, 1000);
            _lastErrorAtUtc = DateTimeOffset.UtcNow;
        }

        _state.ReportError("Suricata", message);

        _state.SetEngine(new EngineSnapshot(
            IsRunning ? "Running" : "Error",
            _version,
            _process?.Id,
            _startedAtUtc,
            _activeInterfaceId,
            _activeInterfaceName,
            false,
            Truncate(message, 1000),
            _lastErrorAtUtc,
            _restartCount));
    }

    private void RememberDiagnostic(string line)
    {
        _recentDiagnostics.Enqueue(Truncate(line, 500));

        while (_recentDiagnostics.Count > 50)
        {
            _recentDiagnostics.TryDequeue(out _);
        }
    }

    private void TryDeleteStalePidFile(string pidPath)
    {
        try
        {
            if (!File.Exists(pidPath))
            {
                return;
            }

            var text = File.ReadAllText(pidPath).Trim();

            if (int.TryParse(
                text,
                NumberStyles.Integer,
                CultureInfo.InvariantCulture,
                out var pid))
            {
                try
                {
                    using var existing = Process.GetProcessById(pid);

                    if (!existing.HasExited)
                    {
                        throw new InvalidOperationException(
                            $"A Suricata process with PID {pid} is already running. Refusing to start a second engine instance.");
                    }
                }
                catch (ArgumentException)
                {
                    // No process with that PID; the pid file is stale.
                }
            }

            File.Delete(pidPath);
        }
        catch (InvalidOperationException)
        {
            throw;
        }
        catch (Exception ex)
        {
            _logger.LogDebug(
                ex,
                "Stale Suricata pid file could not be removed.");
        }
    }

    private async Task<ProcessResult> RunProcessAsync(
        string executable,
        IEnumerable<string> arguments,
        TimeSpan timeout,
        CancellationToken cancellationToken)
    {
        using var process = new Process
        {
            StartInfo = new ProcessStartInfo
            {
                FileName = executable,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            }
        };

        foreach (var argument in arguments)
        {
            process.StartInfo.ArgumentList.Add(argument);
        }

        using var timeoutSource =
            CancellationTokenSource.CreateLinkedTokenSource(
                cancellationToken);

        timeoutSource.CancelAfter(timeout);

        try
        {
            if (!process.Start())
            {
                return new ProcessResult(-1, "Process could not be started.");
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
                    .Where(x => !string.IsNullOrWhiteSpace(x))
                    .Select(x => x.Trim()));

            return new ProcessResult(
                process.ExitCode,
                Truncate(combined, 2000) ?? string.Empty);
        }
        catch (OperationCanceledException)
            when (!cancellationToken.IsCancellationRequested)
        {
            try
            {
                process.Kill(entireProcessTree: true);
            }
            catch
            {
                // Best effort.
            }

            return new ProcessResult(
                -1,
                $"Process timed out after {timeout.TotalSeconds:0} seconds.");
        }
    }

    private static string Truncate(
        string value,
        int maxLength) =>
        value.Length <= maxLength
            ? value
            : value[..maxLength];

    private sealed record ProcessResult(
        int ExitCode,
        string OutputTail);
}
