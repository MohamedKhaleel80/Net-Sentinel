using System.Text.RegularExpressions;

namespace NetSentinel.WindowsAgent.Configuration;

public static class AgentConfigurationValidator
{
    private static readonly Regex SensorIdPattern = new(
        "^[A-Za-z0-9._-]{1,100}$",
        RegexOptions.Compiled | RegexOptions.CultureInvariant);

    public static IReadOnlyList<string> Validate(AgentOptions options)
    {
        var errors = new List<string>();

        if (string.IsNullOrWhiteSpace(options.SensorId))
        {
            errors.Add(
                "Agent:SensorId is required. Use a stable value such as 'HOSTNAME-ids01'.");
        }
        else if (!SensorIdPattern.IsMatch(options.SensorId))
        {
            errors.Add(
                "Agent:SensorId may contain only letters, digits, '.', '_' and '-' (maximum 100 characters).");
        }

        if (options.MonitoringMode is not ("HostMonitoring" or "NetworkWide"))
        {
            errors.Add(
                "Agent:MonitoringMode must be HostMonitoring or NetworkWide.");
        }

        if (string.IsNullOrWhiteSpace(options.DataRoot))
        {
            errors.Add(
                "Agent:DataRoot is required. Use one absolute directory for all persistent Agent data, for example %ProgramData%\\NetSentinel or D:\\NetSentinel\\Data.");
        }
        else
        {
            var expandedDataRoot = Environment.ExpandEnvironmentVariables(
                options.DataRoot.Trim());

            if (!Path.IsPathFullyQualified(expandedDataRoot))
            {
                errors.Add(
                    "Agent:DataRoot must be an absolute path, or an environment-variable path that expands to an absolute path. Relative DataRoot values are not accepted because they depend on the process working directory.");
            }
        }

        if (string.IsNullOrWhiteSpace(options.StateDirectory))
        {
            errors.Add(
                "Agent:StateDirectory is required. It is resolved relative to Agent:DataRoot.");
        }

        if (string.IsNullOrWhiteSpace(options.Logging.FilePath))
        {
            errors.Add("Agent:Logging:FilePath is required.");
        }

        if (string.IsNullOrWhiteSpace(options.Backend.ApiKeyProtectedFile))
        {
            errors.Add("Agent:Backend:ApiKeyProtectedFile is required.");
        }

        if (string.IsNullOrWhiteSpace(options.Suricata.PidFilePath))
        {
            errors.Add("Agent:Suricata:PidFilePath is required.");
        }

        if (options.HeartbeatIntervalSeconds < 5 ||
            options.HeartbeatIntervalSeconds > 3600)
        {
            errors.Add(
                "Agent:HeartbeatIntervalSeconds must be between 5 and 3600.");
        }

        if (options.EnginePollIntervalSeconds is < 1 or > 60)
        {
            errors.Add(
                "Agent:EnginePollIntervalSeconds must be between 1 and 60.");
        }

        if (options.EvePollIntervalMilliseconds is < 100 or > 60000)
        {
            errors.Add(
                "Agent:EvePollIntervalMilliseconds must be between 100 and 60000.");
        }

        if (!Uri.TryCreate(
            options.Backend.BaseUrl,
            UriKind.Absolute,
            out var backendUri))
        {
            errors.Add(
                "Agent:Backend:BaseUrl must be an absolute URL.");
        }
        else
        {
            if (backendUri.Scheme != Uri.UriSchemeHttps)
            {
                var isLoopback =
                    backendUri.IsLoopback &&
                    backendUri.Scheme == Uri.UriSchemeHttp;

                if (!isLoopback || !options.Backend.AllowHttpOnLoopback)
                {
                    errors.Add(
                        "Agent:Backend:BaseUrl must use HTTPS. Plain HTTP is allowed only for an explicit loopback development backend with AllowHttpOnLoopback=true.");
                }
            }

            if (!string.IsNullOrEmpty(backendUri.Query) ||
                !string.IsNullOrEmpty(backendUri.Fragment))
            {
                errors.Add(
                    "Agent:Backend:BaseUrl must not contain a query string or fragment.");
            }
        }

        if (string.IsNullOrWhiteSpace(options.Suricata.ConfigPath))
        {
            errors.Add("Agent:Suricata:ConfigPath is required.");
        }

        if (string.IsNullOrWhiteSpace(options.Suricata.RulesDirectory))
        {
            errors.Add("Agent:Suricata:RulesDirectory is required.");
        }

        if (string.IsNullOrWhiteSpace(options.Suricata.EveJsonPath))
        {
            errors.Add("Agent:Suricata:EveJsonPath is required.");
        }

        if (string.IsNullOrWhiteSpace(options.Suricata.LogDirectory))
        {
            errors.Add("Agent:Suricata:LogDirectory is required.");
        }

        if (options.Backend.BatchSize is < 1 or > 500)
        {
            errors.Add(
                "Agent:Backend:BatchSize must be between 1 and 500 (backend limit).");
        }

        if (options.Backend.RequestTimeoutSeconds is < 5 or > 300)
        {
            errors.Add(
                "Agent:Backend:RequestTimeoutSeconds must be between 5 and 300.");
        }

        if (options.Queue.MaxPendingEvents < 100)
        {
            errors.Add(
                "Agent:Queue:MaxPendingEvents must be at least 100.");
        }

        if (options.Queue.MaxDatabaseBytes < 16 * 1024 * 1024)
        {
            errors.Add(
                "Agent:Queue:MaxDatabaseBytes must be at least 16 MB.");
        }

        if (string.IsNullOrWhiteSpace(options.Queue.Path))
        {
            errors.Add("Agent:Queue:Path is required.");
        }

        return errors;
    }
}
