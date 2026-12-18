using NetSentinel.WindowsAgent.Capture;

namespace NetSentinel.WindowsAgent.Tests;

public sealed class CaptureFilterValidatorTests
{
    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("udp port 53")]
    [InlineData("tcp port 443 and host 10.0.0.10")]
    [InlineData("icmp[icmptype] == icmp-echo")]
    public void Accepts_standard_bpf_expressions(string? filter)
    {
        Assert.True(CaptureFilterValidator.IsValid(filter));
    }

    [Theory]
    [InlineData("udp port 53; whoami")]
    [InlineData("tcp port 443 | powershell")]
    [InlineData("host 10.0.0.1 && del")]
    [InlineData("host 10.0.0.1 > file")]
    [InlineData("host 10.0.0.1 < file")]
    [InlineData("host 10.0.0.1 $HOME")]
    [InlineData("host \"10.0.0.1\"")]
    [InlineData("host '10.0.0.1'")]
    [InlineData("host `10.0.0.1`")]
    [InlineData("udp\0port 53")]
    public void Rejects_shell_metacharacters_and_control_characters(
        string filter)
    {
        Assert.False(CaptureFilterValidator.IsValid(filter));
    }

    [Fact]
    public void Rejects_overlong_expressions()
    {
        Assert.False(
            CaptureFilterValidator.IsValid(
                new string('a', 257)));
    }
}
