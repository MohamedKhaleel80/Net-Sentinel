namespace NetSentinel.WindowsAgent.Configuration;

public static class PathResolver
{
    /// <summary>
    /// Expands environment variables and resolves relative paths against a
    /// base directory. Absolute paths are returned normalized.
    /// </summary>
    public static string Resolve(
        string? path,
        string baseDirectory)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return string.Empty;
        }

        var expanded = Environment.ExpandEnvironmentVariables(path.Trim());

        return Path.GetFullPath(
            Path.IsPathRooted(expanded)
                ? expanded
                : Path.Combine(baseDirectory, expanded));
    }

    public static string EnsureDirectory(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return path;
        }

        Directory.CreateDirectory(path);
        return path;
    }
}
