using Microsoft.Extensions.Logging.Abstractions;
using NetSentinel.API.Services;
using NetSentinel.API.Services.Firewall;

namespace NetSentinel.API.Tests;

public sealed class FirewallServiceTests
{
    [Fact]
    public async Task Windows_block_is_verified_by_read_back()
    {
        var ruleName = RuleName("192.0.2.10");
        var showCount = 0;

        var runner = new FakeRunner((_, args) =>
        {
            var command = string.Join(' ', args);

            if (command.Contains("show rule", StringComparison.Ordinal))
            {
                showCount++;
                return showCount == 1
                    ? Failure("No rules match the specified criteria.")
                    : Success(
                        $"Rule Name: {ruleName}\r\nRemoteIP: 192.0.2.10\r\nAction: Block");
            }

            if (command.Contains("add rule", StringComparison.Ordinal))
            {
                Assert.Contains("remoteip=192.0.2.10", command);
                return Success(string.Empty);
            }

            return Failure("Unexpected command");
        });

        var service = new FirewallService(
            runner,
            NullLogger<FirewallService>.Instance,
            FirewallPlatform.Windows);

        var result = await service.BlockIpAsync("192.0.2.10");

        Assert.Equal(FirewallEnforcementOutcome.Verified, result.Outcome);
        Assert.Equal(ruleName, result.RuleName);
        Assert.Equal(3, runner.Calls.Count);
        Assert.All(runner.Calls, call => Assert.Equal("netsh", call.FileName));
    }

    [Fact]
    public async Task Windows_existing_rule_is_idempotent()
    {
        var ruleName = RuleName("192.0.2.10");
        var runner = new FakeRunner((_, _) => Success(
            $"Rule Name: {ruleName}\r\nRemoteIP: 192.0.2.10"));

        var service = new FirewallService(
            runner,
            NullLogger<FirewallService>.Instance,
            FirewallPlatform.Windows);

        var result = await service.BlockIpAsync("192.0.2.10");

        Assert.Equal(FirewallEnforcementOutcome.AlreadyApplied, result.Outcome);
        Assert.Single(runner.Calls);
    }

    [Fact]
    public async Task Windows_privilege_failure_is_not_reported_as_blocked()
    {
        var runner = new FakeRunner((_, args) =>
        {
            var command = string.Join(' ', args);
            return command.Contains("add rule", StringComparison.Ordinal)
                ? Failure("The requested operation requires elevation.")
                : Failure("No rules match the specified criteria.");
        });

        var service = new FirewallService(
            runner,
            NullLogger<FirewallService>.Instance,
            FirewallPlatform.Windows);

        var result = await service.BlockIpAsync("192.0.2.10");

        Assert.Equal(FirewallEnforcementOutcome.PrivilegeRequired, result.Outcome);
        Assert.False(result.IsVerified);
    }

    [Fact]
    public async Task Windows_success_without_read_back_is_a_failure()
    {
        var runner = new FakeRunner((_, args) =>
        {
            var command = string.Join(' ', args);
            if (command.Contains("add rule", StringComparison.Ordinal))
            {
                return Success(string.Empty);
            }

            return Failure("No rules match the specified criteria.");
        });

        var service = new FirewallService(
            runner,
            NullLogger<FirewallService>.Instance,
            FirewallPlatform.Windows);

        var result = await service.BlockIpAsync("192.0.2.10");

        Assert.Equal(FirewallEnforcementOutcome.Failed, result.Outcome);
        Assert.False(result.IsVerified);
    }

    [Fact]
    public async Task Windows_unblock_deletes_only_the_net_sentinel_rule_and_verifies_removal()
    {
        var ruleName = RuleName("192.0.2.10");
        var deleted = false;

        var runner = new FakeRunner((_, args) =>
        {
            var command = string.Join(' ', args);
            if (command.Contains("delete rule", StringComparison.Ordinal))
            {
                deleted = true;
                return Success(string.Empty);
            }

            return deleted
                ? Failure("No rules match the specified criteria.")
                : Success($"Rule Name: {ruleName}\r\nRemoteIP: 192.0.2.10");
        });

        var service = new FirewallService(
            runner,
            NullLogger<FirewallService>.Instance,
            FirewallPlatform.Windows);

        var result = await service.UnblockIpAsync("192.0.2.10");

        Assert.Equal(FirewallEnforcementOutcome.Removed, result.Outcome);
        Assert.Contains(
            runner.Calls,
            call => string.Join(' ', call.Arguments).Contains(
                $"delete rule name={ruleName}",
                StringComparison.Ordinal));
        Assert.DoesNotContain(
            runner.Calls,
            call => string.Join(' ', call.Arguments).Contains(
                "set allprofiles",
                StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task Linux_block_uses_a_dedicated_chain_and_verifies_the_rule()
    {
        var chainCreated = false;
        var jumpCreated = false;
        var ruleCreated = false;

        var runner = new FakeRunner((_, args) =>
        {
            var command = string.Join(' ', args);
            if (command.Contains("-S NETSENTINEL_BLOCK", StringComparison.Ordinal))
            {
                return chainCreated
                    ? Success("-N NETSENTINEL_BLOCK")
                    : Failure("No chain/target/match by that name.");
            }

            if (command.Contains("-N NETSENTINEL_BLOCK", StringComparison.Ordinal))
            {
                chainCreated = true;
                return Success(string.Empty);
            }

            if (command.Contains("-C INPUT -j NETSENTINEL_BLOCK", StringComparison.Ordinal))
            {
                return jumpCreated
                    ? Success(string.Empty)
                    : Failure("Rule does not exist.");
            }

            if (command.Contains("-I INPUT 1 -j NETSENTINEL_BLOCK", StringComparison.Ordinal))
            {
                jumpCreated = true;
                return Success(string.Empty);
            }

            if (command.Contains("-A NETSENTINEL_BLOCK", StringComparison.Ordinal))
            {
                ruleCreated = true;
                return Success(string.Empty);
            }

            if (command.Contains("-C NETSENTINEL_BLOCK", StringComparison.Ordinal))
            {
                return ruleCreated
                    ? Success(string.Empty)
                    : Failure("Rule does not exist.");
            }

            return Failure("Unexpected command");
        });

        var service = new FirewallService(
            runner,
            NullLogger<FirewallService>.Instance,
            FirewallPlatform.Linux);

        var result = await service.BlockIpAsync("192.0.2.0/24");

        Assert.Equal(FirewallEnforcementOutcome.Verified, result.Outcome);
        Assert.Contains(
            runner.Calls,
            call => string.Join(' ', call.Arguments).Contains(
                "-s 192.0.2.0/24 -j DROP",
                StringComparison.Ordinal));
        Assert.All(runner.Calls, call => Assert.Equal("iptables", call.FileName));
    }

    [Fact]
    public async Task Unsupported_platform_does_not_run_any_command()
    {
        var runner = new FakeRunner((_, _) => Success(string.Empty));
        var service = new FirewallService(
            runner,
            NullLogger<FirewallService>.Instance,
            FirewallPlatform.Unsupported);

        var result = await service.BlockIpAsync("192.0.2.10");

        Assert.Equal(FirewallEnforcementOutcome.Unsupported, result.Outcome);
        Assert.Empty(runner.Calls);
    }

    [Fact]
    public async Task Invalid_target_is_rejected_before_the_runner()
    {
        var runner = new FakeRunner((_, _) => Success(string.Empty));
        var service = new FirewallService(
            runner,
            NullLogger<FirewallService>.Instance,
            FirewallPlatform.Windows);

        var result = await service.BlockIpAsync("not-an-ip");

        Assert.Equal(FirewallEnforcementOutcome.Failed, result.Outcome);
        Assert.Empty(runner.Calls);
    }

    private static string RuleName(string address)
    {
        Assert.True(FirewallTarget.TryNormalize(address, out var target, out _));
        return target!.RuleName;
    }

    private static FirewallCommandResult Success(string output) =>
        new(0, output, string.Empty, TimedOut: false, StartError: null);

    private static FirewallCommandResult Failure(string error) =>
        new(1, string.Empty, error, TimedOut: false, StartError: null);

    private sealed class FakeRunner : IFirewallCommandRunner
    {
        private readonly Func<string, IReadOnlyList<string>, FirewallCommandResult>
            _handler;

        public FakeRunner(
            Func<string, IReadOnlyList<string>, FirewallCommandResult> handler)
        {
            _handler = handler;
        }

        public List<(string FileName, IReadOnlyList<string> Arguments)> Calls
        {
            get;
        } = new();

        public Task<FirewallCommandResult> RunAsync(
            string fileName,
            IReadOnlyList<string> arguments,
            TimeSpan timeout,
            CancellationToken cancellationToken = default)
        {
            Calls.Add((fileName, arguments.ToArray()));
            return Task.FromResult(_handler(fileName, arguments));
        }
    }
}
