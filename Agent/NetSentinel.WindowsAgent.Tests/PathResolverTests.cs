using NetSentinel.WindowsAgent.Configuration;

namespace NetSentinel.WindowsAgent.Tests;

public sealed class PathResolverTests
{
    [Fact]
    public void Resolve_ExpandsEnvironmentVariables()
    {
        var expected = Path.Combine(
            Path.GetTempPath().TrimEnd(Path.DirectorySeparatorChar),
            "netsentinel-test");

        var resolved = PathResolver.Resolve(
            "%TEMP%\\netsentinel-test",
            AppContext.BaseDirectory);

        Assert.Equal(
            Path.GetFullPath(expected),
            resolved,
            ignoreCase: true);
    }

    [Fact]
    public void Resolve_CombinesRelativePathsWithBaseDirectory()
    {
        var baseDirectory = Path.Combine(
            Path.GetTempPath(),
            "netsentinel-base");

        var resolved = PathResolver.Resolve(
            "logs\\agent.log",
            baseDirectory);

        Assert.Equal(
            Path.GetFullPath(Path.Combine(baseDirectory, "logs", "agent.log")),
            resolved,
            ignoreCase: true);
    }

    [Fact]
    public void Resolve_ReturnsAbsolutePathsUnchanged()
    {
        var path = Path.Combine(
            Path.GetTempPath(),
            "netsentinel-absolute",
            "eve.json");

        Assert.Equal(
            Path.GetFullPath(path),
            PathResolver.Resolve(path, "C:\\ignored"),
            ignoreCase: true);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void Resolve_ReturnsEmptyForMissingPath(string? path)
    {
        Assert.Equal(string.Empty, PathResolver.Resolve(path, "C:\\base"));
    }

    [Fact]
    public void EnsureDirectory_CreatesMissingDirectory()
    {
        using var temp = new TempDirectory();
        var path = temp.File("nested\\logs");

        var returned = PathResolver.EnsureDirectory(path);

        Assert.Equal(path, returned);
        Assert.True(Directory.Exists(path));
    }
}
