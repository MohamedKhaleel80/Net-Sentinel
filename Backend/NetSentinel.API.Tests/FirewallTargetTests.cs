using NetSentinel.API.Services.Firewall;

namespace NetSentinel.API.Tests;

public sealed class FirewallTargetTests
{
    [Theory]
    [InlineData("192.0.2.10", "192.0.2.10", null)]
    [InlineData("192.0.2.10/24", "192.0.2.0/24", 24)]
    [InlineData(" 2001:db8::1 ", "2001:db8::1", null)]
    [InlineData("2001:db8::1/64", "2001:db8::/64", 64)]
    public void Valid_addresses_are_normalized(
        string input,
        string expected,
        int? expectedPrefix)
    {
        Assert.True(
            FirewallTarget.TryNormalize(input, out var target, out var error),
            error);

        Assert.NotNull(target);
        Assert.Equal(expected, target!.Canonical);
        Assert.Equal(expectedPrefix, target.Prefix);
    }

    [Theory]
    [InlineData("")]
    [InlineData("not-an-ip")]
    [InlineData("192.0.2.0/0")]
    [InlineData("192.0.2.0/33")]
    [InlineData("2001:db8::/0")]
    [InlineData("2001:db8::/129")]
    [InlineData("192.0.2.0/24/8")]
    [InlineData("0.0.0.0")]
    public void Unsafe_or_invalid_targets_are_rejected(string input)
    {
        Assert.False(
            FirewallTarget.TryNormalize(input, out _, out var error));
        Assert.NotEmpty(error);
    }

    [Fact]
    public void Rule_name_is_deterministic_and_safe_to_interpolate_as_an_argument()
    {
        FirewallTarget.TryNormalize(
            "2001:db8::/64",
            out var first,
            out _);
        FirewallTarget.TryNormalize(
            "2001:db8::/64",
            out var second,
            out _);

        Assert.Equal(first!.RuleName, second!.RuleName);
        Assert.StartsWith("NetSentinel-Block-", first.RuleName);
        Assert.DoesNotContain(":", first.RuleName);
    }
}
