using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Logging.Abstractions;
using NetSentinel.WindowsAgent.Configuration;

namespace NetSentinel.WindowsAgent.Tests;

public sealed class AgentSecretProviderTests
{
    private const string EnvironmentVariable = "NETSENTINEL_IDS_API_KEY";

    private static AgentSecretProvider CreateProvider(AgentOptions options) =>
        new(
            TestOptions.Wrapped(options),
            NullLogger<AgentSecretProvider>.Instance);

    [Fact]
    public void GetApiKey_PrefersExplicitConfiguration()
    {
        var options = TestOptions.Agent();
        options.Backend.ApiKey = "explicit-key";
        options.Backend.ApiKeyProtectedFile = "missing-file.bin";

        using var _ = new EnvironmentScope(EnvironmentVariable, "environment-key");

        Assert.Equal("explicit-key", CreateProvider(options).GetApiKey());
    }

    [Fact]
    public void GetApiKey_FallsBackToEnvironmentVariable()
    {
        using var temp = new TempDirectory();
        var options = TestOptions.Agent();
        options.Backend.ApiKey = "";
        options.Backend.ApiKeyProtectedFile = temp.File("missing.bin");

        using var _ = new EnvironmentScope(EnvironmentVariable, "environment-key");

        Assert.Equal("environment-key", CreateProvider(options).GetApiKey());
    }

    [Fact]
    public void GetApiKey_ReadsDpapiProtectedFile()
    {
        using var temp = new TempDirectory();
        var path = temp.File("ids-api-key.bin");
        var expected = "dpapi-key-" + Guid.NewGuid().ToString("N");

        var protectedBytes = ProtectedData.Protect(
            Encoding.UTF8.GetBytes(expected),
            optionalEntropy: null,
            DataProtectionScope.LocalMachine);

        File.WriteAllBytes(path, protectedBytes);

        var options = TestOptions.Agent();
        options.Backend.ApiKey = "";
        options.Backend.ApiKeyProtectedFile = path;
        options.Backend.ApiKeyProtectionScope = "LocalMachine";

        using var _ = new EnvironmentScope(EnvironmentVariable, null);

        Assert.Equal(expected, CreateProvider(options).GetApiKey());
    }

    [Fact]
    public void GetApiKey_ReturnsNullWhenNoSourceIsConfigured()
    {
        using var temp = new TempDirectory();
        var options = TestOptions.Agent();
        options.Backend.ApiKey = "";
        options.Backend.ApiKeyProtectedFile = temp.File("missing.bin");

        using var _ = new EnvironmentScope(EnvironmentVariable, null);

        Assert.Null(CreateProvider(options).GetApiKey());
    }

    [Fact]
    public void GetApiKey_ReturnsNullForUnreadableProtectedFile()
    {
        using var temp = new TempDirectory();
        var path = temp.File("ids-api-key.bin");
        File.WriteAllBytes(path, new byte[] { 1, 2, 3, 4, 5 });

        var options = TestOptions.Agent();
        options.Backend.ApiKey = "";
        options.Backend.ApiKeyProtectedFile = path;

        using var _ = new EnvironmentScope(EnvironmentVariable, null);

        Assert.Null(CreateProvider(options).GetApiKey());
    }

    private sealed class EnvironmentScope : IDisposable
    {
        private readonly string _name;
        private readonly string? _previous;

        public EnvironmentScope(string name, string? value)
        {
            _name = name;
            _previous = Environment.GetEnvironmentVariable(name);
            Environment.SetEnvironmentVariable(name, value);
        }

        public void Dispose()
        {
            Environment.SetEnvironmentVariable(_name, _previous);
        }
    }
}
