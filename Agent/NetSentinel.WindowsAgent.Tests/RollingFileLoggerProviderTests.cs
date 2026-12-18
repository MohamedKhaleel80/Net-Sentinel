using Microsoft.Extensions.Logging;
using NetSentinel.WindowsAgent.Logging;

namespace NetSentinel.WindowsAgent.Tests;

public sealed class RollingFileLoggerProviderTests
{
    [Fact]
    public void Provider_WritesFormattedEntriesToDisk()
    {
        using var temp = new TempDirectory();
        var path = temp.File("logs\\agent.log");

        using (var provider = new RollingFileLoggerProvider(
            path,
            10 * 1024 * 1024,
            3,
            "Information"))
        {
            var logger = provider.CreateLogger("NetSentinel.Test");

            logger.LogInformation("first entry");
            logger.LogWarning("second entry");
            logger.LogDebug("filtered entry");
        }

        var text = File.ReadAllText(path);

        Assert.Contains("first entry", text);
        Assert.Contains("second entry", text);
        Assert.DoesNotContain("filtered entry", text);
        Assert.Contains("[Information]", text);
        Assert.Contains("[Warning]", text);
    }

    [Fact]
    public void Provider_RotatesWhenFileWouldExceedLimit()
    {
        using var temp = new TempDirectory();
        var path = temp.File("agent.log");
        var padding = new string('x', 600 * 1024);

        using (var provider = new RollingFileLoggerProvider(
            path,
            1024 * 1024,
            2,
            "Information"))
        {
            var logger = provider.CreateLogger("NetSentinel.Rotation");

            logger.LogInformation("first-message " + padding);
            logger.LogInformation("second-message " + padding);
        }

        Assert.True(File.Exists(path));
        Assert.True(File.Exists(path + ".1"));
        Assert.Contains("first-message", File.ReadAllText(path + ".1"));
        Assert.Contains("second-message", File.ReadAllText(path));
    }

    [Fact]
    public void Provider_DoesNotCreateFileWhenNothingIsLogged()
    {
        using var temp = new TempDirectory();
        var path = temp.File("logs\\empty.log");

        using (var provider = new RollingFileLoggerProvider(
            path,
            1024 * 1024,
            2,
            "Information"))
        {
            var logger = provider.CreateLogger("NetSentinel.Empty");
            logger.LogDebug("suppressed");
        }

        Assert.False(File.Exists(path));
    }
}
