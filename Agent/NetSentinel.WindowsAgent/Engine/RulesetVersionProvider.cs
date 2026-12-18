using System.Security.Cryptography;
using System.Text;
using NetSentinel.WindowsAgent.Configuration;

namespace NetSentinel.WindowsAgent.Engine;

/// <summary>
/// Produces a deterministic identifier for the installed local rule set so the
/// backend can display which rules the sensor is using.
/// </summary>
public sealed class RulesetVersionProvider
{
    private readonly AgentOptions _options;

    public RulesetVersionProvider(IOptions<AgentOptions> options)
    {
        _options = options.Value;
    }

    public string GetVersion()
    {
        var directory = AgentPathResolver.ResolveAgainstDataRoot(
            _options,
            _options.Suricata.RulesDirectory,
            "Agent:Suricata:RulesDirectory");

        if (!Directory.Exists(directory))
        {
            return "rules-missing";
        }

        try
        {
            var files = Directory
                .EnumerateFiles(directory, "*.rules", SearchOption.TopDirectoryOnly)
                .OrderBy(x => x, StringComparer.OrdinalIgnoreCase)
                .ToList();

            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);

            foreach (var file in files)
            {
                var name = Path.GetFileName(file);
                hash.AppendData(Encoding.UTF8.GetBytes(name));

                using var stream = File.OpenRead(file);
                var buffer = new byte[64 * 1024];
                int read;

                while ((read = stream.Read(buffer, 0, buffer.Length)) > 0)
                {
                    hash.AppendData(buffer, 0, read);
                }
            }

            var digest = Convert.ToHexString(hash.GetHashAndReset())
                .ToLowerInvariant();

            return $"netsentinel-{digest[..12]}-{files.Count}";
        }
        catch (Exception)
        {
            return "rules-unreadable";
        }
    }
}
