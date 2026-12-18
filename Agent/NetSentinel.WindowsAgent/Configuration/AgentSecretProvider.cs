using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Options;

namespace NetSentinel.WindowsAgent.Configuration;

public interface IAgentSecretProvider
{
    /// <summary>
    /// Returns the IDS Agent API key without logging it. Null when no secure
    /// source is configured.
    /// </summary>
    string? GetApiKey();
}

/// <summary>
/// Resolves the Agent API key from, in order: explicit configuration (usually
/// an environment variable), NETSENTINEL_IDS_API_KEY, or a DPAPI-protected
/// local file created by the installer.
/// </summary>
public sealed class AgentSecretProvider : IAgentSecretProvider
{
    private readonly AgentOptions _options;
    private readonly ILogger<AgentSecretProvider> _logger;

    public AgentSecretProvider(
        IOptions<AgentOptions> options,
        ILogger<AgentSecretProvider> logger)
    {
        _options = options.Value;
        _logger = logger;
    }

    public string? GetApiKey()
    {
        if (!string.IsNullOrWhiteSpace(_options.Backend.ApiKey))
        {
            return _options.Backend.ApiKey.Trim();
        }

        var environmentKey =
            Environment.GetEnvironmentVariable("NETSENTINEL_IDS_API_KEY");

        if (!string.IsNullOrWhiteSpace(environmentKey))
        {
            return environmentKey.Trim();
        }

        var file = AgentPathResolver.ResolveAgainstDataRoot(
            _options,
            _options.Backend.ApiKeyProtectedFile,
            "Agent:Backend:ApiKeyProtectedFile");

        if (!File.Exists(file))
        {
            return null;
        }

        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
        {
            _logger.LogError(
                "A DPAPI-protected Agent key file exists, but DPAPI is only available on Windows.");
            return null;
        }

        try
        {
            var protectedBytes = File.ReadAllBytes(file);

            var scope =
                string.Equals(
                    _options.Backend.ApiKeyProtectionScope,
                    "CurrentUser",
                    StringComparison.OrdinalIgnoreCase)
                    ? DataProtectionScope.CurrentUser
                    : DataProtectionScope.LocalMachine;

            var plainBytes = ProtectedData.Unprotect(
                protectedBytes,
                optionalEntropy: null,
                scope);

            var key = Encoding.UTF8.GetString(plainBytes).Trim();

            CryptographicOperations.ZeroMemory(plainBytes);

            return string.IsNullOrWhiteSpace(key)
                ? null
                : key;
        }
        catch (Exception ex)
        {
            _logger.LogError(
                ex,
                "The DPAPI-protected Agent API key file could not be decrypted. Re-run the installation secret step with the same Windows account or machine.");
            return null;
        }
    }
}
