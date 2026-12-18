using NetSentinel.WindowsAgent.Engine;

namespace NetSentinel.WindowsAgent.Tests;

public sealed class SuricataVersionParsingTests
{
    [Fact]
    public void ParseVersionOutput_SkipsWin32ServiceInfoLine()
    {
        const string output =
            "Info: win32-service: Running as service: no\r\n" +
            "This is Suricata version 8.0.8 RELEASE\r\n";

        Assert.Equal("8.0.8", SuricataProcessManager.ParseVersionOutput(output));
    }

    [Fact]
    public void ParseVersionOutput_HandlesBareVersionLine()
    {
        Assert.Equal(
            "8.0.8",
            SuricataProcessManager.ParseVersionOutput(
                "This is Suricata version 8.0.8 RELEASE"));
    }

    [Fact]
    public void ParseVersionOutput_HandlesSuricataPrefixedOutput()
    {
        Assert.Equal(
            "7.0.10",
            SuricataProcessManager.ParseVersionOutput(
                "i: suricata: This is Suricata version 7.0.10 RELEASE running in SYSTEM mode"));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("Info: win32-service: Running as service: no")]
    [InlineData("Suricata version")]
    public void ParseVersionOutput_ReturnsNullWhenNoVersionIsPresent(string? output)
    {
        Assert.Null(SuricataProcessManager.ParseVersionOutput(output));
    }
}
