using System.Text.Json;

namespace NetSentinel.WindowsAgent.Configuration;

/// <summary>
/// Effective, absolute runtime paths for one Agent instance. Every persistent
/// path is derived from a single DataRoot so the service never depends on the
/// current working directory or the installation directory.
/// </summary>
public sealed record AgentRuntimePaths(
    string DataRoot,
    string StateDirectory,
    string CheckpointPath,
    string InterfaceSelectionPath,
    string QueuePath,
    string AgentLogPath,
    string SuricataConfigPath,
    string SuricataRulesDirectory,
    string SuricataLogDirectory,
    string EveJsonPath,
    string SuricataPidPath,
    string ApiKeyProtectedFile,
    string SuricataExecutablePath,
    string CaptureDirectory,
    string AnalysisWorkDirectory)
{
    /// <summary>
    /// Dead-letter events are rows in the durable outbox, not separate files.
    /// </summary>
    public string DeadLetterStore => QueuePath;

    public IReadOnlyDictionary<string, string> ToDiagnostics() =>
        new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["DataRoot"] = DataRoot,
            ["StateDirectory"] = StateDirectory,
            ["QueuePath"] = QueuePath,
            ["CheckpointPath"] = CheckpointPath,
            ["InterfaceSelectionPath"] = InterfaceSelectionPath,
            ["AgentLogPath"] = AgentLogPath,
            ["SuricataConfigPath"] = SuricataConfigPath,
            ["SuricataRulesDirectory"] = SuricataRulesDirectory,
            ["SuricataLogDirectory"] = SuricataLogDirectory,
            ["EveJsonPath"] = EveJsonPath,
            ["SuricataPidPath"] = SuricataPidPath,
            ["ApiKeyProtectedFile"] = ApiKeyProtectedFile,
            ["SuricataExecutablePath"] = SuricataExecutablePath,
            ["CaptureDirectory"] = CaptureDirectory,
            ["AnalysisWorkDirectory"] = AnalysisWorkDirectory,
            ["DeadLetterStore"] = DeadLetterStore
        };
}

public static class AgentPathResolver
{
    public const string DiagnosticsFileName = "runtime-paths.json";

    /// <summary>
    /// Expands and validates Agent:DataRoot as an absolute directory path.
    /// </summary>
    public static string ResolveDataRoot(AgentOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        if (string.IsNullOrWhiteSpace(options.DataRoot))
        {
            throw new InvalidOperationException(
                "Agent:DataRoot is required. Configure one absolute directory for all persistent Agent data.");
        }

        var expandedDataRoot = Environment.ExpandEnvironmentVariables(
            options.DataRoot.Trim());

        if (!Path.IsPathFullyQualified(expandedDataRoot))
        {
            throw new InvalidOperationException(
                $"Agent:DataRoot '{options.DataRoot}' must be an absolute path or an environment-variable path that expands to one, such as %ProgramData%\\NetSentinel or D:\\NetSentinel\\Data. Relative paths are not accepted for DataRoot because they would depend on the process working directory.");
        }

        return Path.GetFullPath(expandedDataRoot);
    }

    /// <summary>
    /// Resolves a configured path against Agent:DataRoot instead of the
    /// executable or current working directory.
    /// </summary>
    public static string ResolveAgainstDataRoot(
        AgentOptions options,
        string? path,
        string settingName)
    {
        var dataRoot = ResolveDataRoot(options);
        return ResolvePath(path, dataRoot, settingName);
    }

    /// <summary>
    /// Resolves every persistent path against Agent:DataRoot and writes the
    /// resolved values back to the options object. Called once during startup,
    /// before any hosted service is constructed.
    /// </summary>
    public static AgentRuntimePaths ResolveAndApply(
        AgentOptions options,
        string baseDirectory)
    {
        ArgumentNullException.ThrowIfNull(options);

        var dataRoot = ResolveDataRoot(options);

        EnsureDataRootOutsideInstallDirectory(dataRoot, baseDirectory);

        options.DataRoot = dataRoot;
        options.StateDirectory = ResolveUnderDataRoot(
            options.StateDirectory,
            dataRoot,
            "Agent:StateDirectory");
        options.Queue.Path = ResolveUnderDataRoot(
            options.Queue.Path,
            dataRoot,
            "Agent:Queue:Path");
        options.Logging.FilePath = ResolveUnderDataRoot(
            options.Logging.FilePath,
            dataRoot,
            "Agent:Logging:FilePath");
        options.Backend.ApiKeyProtectedFile = ResolveUnderDataRoot(
            options.Backend.ApiKeyProtectedFile,
            dataRoot,
            "Agent:Backend:ApiKeyProtectedFile");
        options.Suricata.LogDirectory = ResolveUnderDataRoot(
            options.Suricata.LogDirectory,
            dataRoot,
            "Agent:Suricata:LogDirectory");
        options.Suricata.EveJsonPath = ResolveUnderDataRoot(
            options.Suricata.EveJsonPath,
            dataRoot,
            "Agent:Suricata:EveJsonPath");
        options.Suricata.PidFilePath = ResolveUnderDataRoot(
            options.Suricata.PidFilePath,
            dataRoot,
            "Agent:Suricata:PidFilePath");
        options.Capture.Directory = ResolveUnderDataRoot(
            options.Capture.Directory,
            dataRoot,
            "Agent:Capture:Directory");
        options.OfflineAnalysis.WorkDirectory = ResolveUnderDataRoot(
            options.OfflineAnalysis.WorkDirectory,
            dataRoot,
            "Agent:OfflineAnalysis:WorkDirectory");

        // Configuration and rules are installation assets and may legitimately
        // live outside DataRoot. Relative values still resolve against DataRoot.
        options.Suricata.ConfigPath = ResolvePath(
            options.Suricata.ConfigPath,
            dataRoot,
            "Agent:Suricata:ConfigPath");
        options.Suricata.RulesDirectory = ResolvePath(
            options.Suricata.RulesDirectory,
            dataRoot,
            "Agent:Suricata:RulesDirectory");

        var executablePath = string.IsNullOrWhiteSpace(options.Suricata.ExecutablePath)
            ? string.Empty
            : PathResolver.Resolve(
                options.Suricata.ExecutablePath,
                baseDirectory);

        var stateDirectory = options.StateDirectory;

        var paths = new AgentRuntimePaths(
            dataRoot,
            stateDirectory,
            Path.Combine(stateDirectory, "eve-checkpoint.json"),
            Path.Combine(stateDirectory, "interface-selection.json"),
            options.Queue.Path,
            options.Logging.FilePath,
            options.Suricata.ConfigPath,
            options.Suricata.RulesDirectory,
            options.Suricata.LogDirectory,
            options.Suricata.EveJsonPath,
            options.Suricata.PidFilePath,
            options.Backend.ApiKeyProtectedFile,
            executablePath,
            options.Capture.Directory,
            options.OfflineAnalysis.WorkDirectory);

        EnsurePersistentPathsInside(dataRoot, paths);
        return paths;
    }

    /// <summary>
    /// Creates the persistent directories and writes a secret-free diagnostics
    /// file. This proves write access under the actual service identity before
    /// capture or delivery starts.
    /// </summary>
    public static void PrepareDirectories(AgentRuntimePaths paths)
    {
        ArgumentNullException.ThrowIfNull(paths);

        var directories = new HashSet<string>(
            StringComparer.OrdinalIgnoreCase)
        {
            paths.DataRoot,
            paths.StateDirectory,
            Path.GetDirectoryName(paths.QueuePath) ?? paths.DataRoot,
            Path.GetDirectoryName(paths.AgentLogPath) ?? paths.DataRoot,
            Path.GetDirectoryName(paths.SuricataLogDirectory) ?? paths.DataRoot,
            Path.GetDirectoryName(paths.EveJsonPath) ?? paths.DataRoot,
            Path.GetDirectoryName(paths.SuricataPidPath) ?? paths.DataRoot,
            Path.GetDirectoryName(paths.ApiKeyProtectedFile) ?? paths.DataRoot,
            paths.CaptureDirectory,
            paths.AnalysisWorkDirectory
        };

        foreach (var directory in directories)
        {
            try
            {
                Directory.CreateDirectory(directory);
            }
            catch (Exception ex)
            {
                throw new InvalidOperationException(
                    $"The Agent cannot create or access required data directory '{directory}'. " +
                    "Check Agent:DataRoot and the directory ACLs for the service account.",
                    ex);
            }
        }

        var diagnosticsPath = Path.Combine(
            paths.DataRoot,
            DiagnosticsFileName);

        try
        {
            var json = JsonSerializer.Serialize(
                paths.ToDiagnostics(),
                new JsonSerializerOptions { WriteIndented = true });

            File.WriteAllText(diagnosticsPath, json);
        }
        catch (Exception ex)
        {
            throw new InvalidOperationException(
                $"The Agent cannot write its runtime diagnostics file '{diagnosticsPath}'. " +
                "The service account needs write access to Agent:DataRoot.",
                ex);
        }
    }

    private static string ResolveUnderDataRoot(
        string? path,
        string dataRoot,
        string settingName)
    {
        var resolved = ResolvePath(path, dataRoot, settingName);
        EnsureInside(dataRoot, resolved, settingName);
        return resolved;
    }

    /// <summary>
    /// Persistent data must never live under the executable or build output
    /// directory, because publishing, upgrading or cleaning that directory
    /// would destroy the durable queue and checkpoints.
    /// </summary>
    private static void EnsureDataRootOutsideInstallDirectory(
        string dataRoot,
        string baseDirectory)
    {
        if (string.IsNullOrWhiteSpace(baseDirectory))
        {
            return;
        }

        string normalizedBase;

        try
        {
            normalizedBase = Path.GetFullPath(baseDirectory);
        }
        catch (Exception)
        {
            return;
        }

        if (IsSameOrChildPath(normalizedBase, dataRoot))
        {
            throw new InvalidOperationException(
                $"Agent:DataRoot '{dataRoot}' is inside the Agent installation or build output directory '{normalizedBase}'. Persistent runtime data must be stored outside the application directory.");
        }
    }

    private static bool IsSameOrChildPath(
        string parent,
        string candidate)
    {
        var relative = Path.GetRelativePath(parent, candidate);

        return relative == "." ||
               (!Path.IsPathRooted(relative) &&
                relative != ".." &&
                !relative.StartsWith(
                    ".." + Path.DirectorySeparatorChar,
                    StringComparison.Ordinal) &&
                !relative.StartsWith(
                    ".." + Path.AltDirectorySeparatorChar,
                    StringComparison.Ordinal));
    }

    private static string ResolvePath(
        string? path,
        string baseDirectory,
        string settingName)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            throw new InvalidOperationException(
                $"{settingName} is required.");
        }

        return PathResolver.Resolve(path, baseDirectory);
    }

    private static void EnsurePersistentPathsInside(
        string dataRoot,
        AgentRuntimePaths paths)
    {
        foreach (var (name, value) in paths.ToDiagnostics())
        {
            if (string.Equals(name, "SuricataConfigPath", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(name, "SuricataRulesDirectory", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(name, "SuricataExecutablePath", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            EnsureInside(dataRoot, value, name);
        }
    }

    private static void EnsureInside(
        string dataRoot,
        string path,
        string settingName)
    {
        var relative = Path.GetRelativePath(dataRoot, path);

        if (Path.IsPathRooted(relative) ||
            relative == ".." ||
            relative.StartsWith(
                ".." + Path.DirectorySeparatorChar,
                StringComparison.Ordinal) ||
            relative.StartsWith(
                ".." + Path.AltDirectorySeparatorChar,
                StringComparison.Ordinal))
        {
            throw new InvalidOperationException(
                $"{settingName} resolves to '{path}', which is outside Agent:DataRoot '{dataRoot}'. " +
                "Persistent runtime data must remain under the configured DataRoot.");
        }
    }
}
