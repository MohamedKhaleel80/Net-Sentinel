using System.Net;
using Microsoft.Extensions.Logging;
using NetSentinel.API.Services.Firewall;
using NetSentinel.API.Services.Interfaces;

namespace NetSentinel.API.Services;

public enum FirewallPlatform
{
    Windows,
    Linux,
    Unsupported
}

/// <summary>
/// Applies and verifies OS firewall rules for NetSentinel-managed blocks.
/// A database record is only marked Blocked after a successful read-back.
/// </summary>
public sealed class FirewallService : IFirewallService
{
    private const string LinuxChain = "NETSENTINEL_BLOCK";
    private static readonly TimeSpan CommandTimeout = TimeSpan.FromSeconds(15);

    private readonly IFirewallCommandRunner _runner;
    private readonly ILogger<FirewallService> _logger;
    private readonly FirewallPlatform _platform;

    public FirewallService(
        IFirewallCommandRunner runner,
        ILogger<FirewallService> logger,
        FirewallPlatform? platform = null)
    {
        _runner = runner;
        _logger = logger;
        _platform = platform ?? DetectPlatform();
    }

    public static FirewallPlatform DetectPlatform()
    {
        if (OperatingSystem.IsWindows())
        {
            return FirewallPlatform.Windows;
        }

        if (OperatingSystem.IsLinux())
        {
            return FirewallPlatform.Linux;
        }

        return FirewallPlatform.Unsupported;
    }

    public async Task<FirewallEnforcementResult> BlockIpAsync(
        string ipAddress,
        CancellationToken cancellationToken = default)
    {
        if (!FirewallTarget.TryNormalize(
            ipAddress,
            out var target,
            out var validationError))
        {
            return new FirewallEnforcementResult(
                FirewallEnforcementOutcome.Failed,
                validationError);
        }

        return _platform switch
        {
            FirewallPlatform.Windows => await BlockWindowsAsync(
                target!,
                cancellationToken),
            FirewallPlatform.Linux => await BlockLinuxAsync(
                target!,
                cancellationToken),
            _ => UnsupportedResult()
        };
    }

    public async Task<FirewallEnforcementResult> UnblockIpAsync(
        string ipAddress,
        CancellationToken cancellationToken = default)
    {
        if (!FirewallTarget.TryNormalize(
            ipAddress,
            out var target,
            out var validationError))
        {
            return new FirewallEnforcementResult(
                FirewallEnforcementOutcome.Failed,
                validationError);
        }

        return _platform switch
        {
            FirewallPlatform.Windows => await UnblockWindowsAsync(
                target!,
                cancellationToken),
            FirewallPlatform.Linux => await UnblockLinuxAsync(
                target!,
                cancellationToken),
            _ => UnsupportedResult()
        };
    }

    // ---------------------------------------------------------------
    // Windows: netsh advfirewall
    // ---------------------------------------------------------------

    private async Task<FirewallEnforcementResult> BlockWindowsAsync(
        FirewallTarget target,
        CancellationToken cancellationToken)
    {
        var ruleName = target.RuleName;
        var existing = await RunNetshAsync(
            ShowRuleArguments(ruleName),
            cancellationToken);

        if (existing.StartError != null)
        {
            return MapStartError(existing, "netsh");
        }

        if (existing.TimedOut)
        {
            return TimeoutResult(ruleName);
        }

        if (existing.Succeeded &&
            existing.StandardOutput.Contains(
                ruleName,
                StringComparison.OrdinalIgnoreCase))
        {
            return target.OutputContainsTarget(existing.StandardOutput)
                ? new FirewallEnforcementResult(
                    FirewallEnforcementOutcome.AlreadyApplied,
                    "The NetSentinel block rule exists and targets the requested address.",
                    ruleName)
                : new FirewallEnforcementResult(
                    FirewallEnforcementOutcome.Failed,
                    "A NetSentinel-managed rule with the deterministic name exists, but its target did not match the requested address.",
                    ruleName);
        }

        if (IsPrivilegeFailure(existing))
        {
            return PrivilegeResult(ruleName);
        }

        var add = await RunNetshAsync(
            [
                "advfirewall",
                "firewall",
                "add",
                "rule",
                $"name={ruleName}",
                "dir=in",
                "action=block",
                $"remoteip={target.FirewallValue}",
                "profile=any",
                "enable=yes",
                $"description=NetSentinel managed inbound block for {target.Canonical}"
            ],
            cancellationToken);

        if (add.StartError != null)
        {
            return MapStartError(add, "netsh");
        }

        if (add.TimedOut)
        {
            return TimeoutResult(ruleName);
        }

        if (!add.Succeeded)
        {
            var message = CombineOutput(add);
            if (message.Contains(
                "already exists",
                StringComparison.OrdinalIgnoreCase))
            {
                return await VerifyWindowsAsync(target, ruleName, cancellationToken);
            }

            return MapCommandFailure(
                add,
                "Adding the Windows firewall rule",
                ruleName);
        }

        await AuditFirewallResultAsync(
            "BlockIp",
            target,
            ruleName,
            "Rule add command completed; verifying.");

        return await VerifyWindowsAsync(target, ruleName, cancellationToken);
    }

    private async Task<FirewallEnforcementResult> UnblockWindowsAsync(
        FirewallTarget target,
        CancellationToken cancellationToken)
    {
        var ruleName = target.RuleName;
        var existing = await RunNetshAsync(
            ShowRuleArguments(ruleName),
            cancellationToken);

        if (existing.StartError != null)
        {
            return MapStartError(existing, "netsh");
        }

        if (existing.TimedOut)
        {
            return TimeoutResult(ruleName);
        }

        if (!existing.Succeeded ||
            !existing.StandardOutput.Contains(
                ruleName,
                StringComparison.OrdinalIgnoreCase))
        {
            return new FirewallEnforcementResult(
                FirewallEnforcementOutcome.AlreadyAbsent,
                "No NetSentinel-managed rule was present for this address.",
                ruleName);
        }

        if (!target.OutputContainsTarget(existing.StandardOutput))
        {
            return new FirewallEnforcementResult(
                FirewallEnforcementOutcome.Failed,
                "The matching NetSentinel rule did not target the requested address; it was not deleted.",
                ruleName);
        }

        var delete = await RunNetshAsync(
            [
                "advfirewall",
                "firewall",
                "delete",
                "rule",
                $"name={ruleName}"
            ],
            cancellationToken);

        if (delete.StartError != null)
        {
            return MapStartError(delete, "netsh");
        }

        if (delete.TimedOut)
        {
            return TimeoutResult(ruleName);
        }

        if (!delete.Succeeded)
        {
            return MapCommandFailure(
                delete,
                "Deleting the Windows firewall rule",
                ruleName);
        }

        var verify = await RunNetshAsync(
            ShowRuleArguments(ruleName),
            cancellationToken);

        if (verify.StartError != null)
        {
            return MapStartError(verify, "netsh");
        }

        if (verify.TimedOut)
        {
            return TimeoutResult(ruleName);
        }

        if (verify.Succeeded &&
            verify.StandardOutput.Contains(
                ruleName,
                StringComparison.OrdinalIgnoreCase))
        {
            return new FirewallEnforcementResult(
                FirewallEnforcementOutcome.Failed,
                "The delete command completed, but read-back still found the NetSentinel rule.",
                ruleName);
        }

        return new FirewallEnforcementResult(
            FirewallEnforcementOutcome.Removed,
            "The NetSentinel-managed rule was removed and read-back no longer finds it.",
            ruleName);
    }

    private async Task<FirewallEnforcementResult> VerifyWindowsAsync(
        FirewallTarget target,
        string ruleName,
        CancellationToken cancellationToken)
    {
        var verify = await RunNetshAsync(
            ShowRuleArguments(ruleName),
            cancellationToken);

        if (verify.StartError != null)
        {
            return MapStartError(verify, "netsh");
        }

        if (verify.TimedOut)
        {
            return TimeoutResult(ruleName);
        }

        if (!verify.Succeeded ||
            !verify.StandardOutput.Contains(
                ruleName,
                StringComparison.OrdinalIgnoreCase))
        {
            return new FirewallEnforcementResult(
                FirewallEnforcementOutcome.Failed,
                "The firewall add command returned success, but read-back could not find the NetSentinel rule.",
                ruleName);
        }

        if (!target.OutputContainsTarget(verify.StandardOutput))
        {
            return new FirewallEnforcementResult(
                FirewallEnforcementOutcome.Failed,
                "The firewall rule was found, but read-back did not confirm the requested target address.",
                ruleName);
        }

        return new FirewallEnforcementResult(
            FirewallEnforcementOutcome.Verified,
            "The Windows firewall rule was added and verified by read-back.",
            ruleName);
    }

    private static IReadOnlyList<string> ShowRuleArguments(string ruleName) =>
        ["advfirewall", "firewall", "show", "rule", $"name={ruleName}", "verbose"];

    // ---------------------------------------------------------------
    // Linux: iptables dedicated chain
    // ---------------------------------------------------------------

    private async Task<FirewallEnforcementResult> BlockLinuxAsync(
        FirewallTarget target,
        CancellationToken cancellationToken)
    {
        var chain = await EnsureLinuxChainAsync(cancellationToken);
        if (chain != null)
        {
            return chain;
        }

        var check = await RunIptablesAsync(
            ["-C", LinuxChain, "-s", target.FirewallValue, "-j", "DROP"],
            cancellationToken);

        if (check.StartError != null)
        {
            return MapStartError(check, "iptables");
        }

        if (check.TimedOut)
        {
            return TimeoutResult(target.RuleName);
        }

        if (IsPrivilegeFailure(check))
        {
            return PrivilegeResult(target.RuleName);
        }

        if (check.Succeeded)
        {
            return new FirewallEnforcementResult(
                FirewallEnforcementOutcome.AlreadyApplied,
                "The NetSentinel iptables rule exists and was verified.",
                target.RuleName);
        }

        var add = await RunIptablesAsync(
            ["-A", LinuxChain, "-s", target.FirewallValue, "-j", "DROP"],
            cancellationToken);

        if (add.StartError != null)
        {
            return MapStartError(add, "iptables");
        }

        if (add.TimedOut)
        {
            return TimeoutResult(target.RuleName);
        }

        if (!add.Succeeded)
        {
            return MapCommandFailure(
                add,
                "Adding the NetSentinel iptables rule",
                target.RuleName);
        }

        var verify = await RunIptablesAsync(
            ["-C", LinuxChain, "-s", target.FirewallValue, "-j", "DROP"],
            cancellationToken);

        if (verify.StartError != null)
        {
            return MapStartError(verify, "iptables");
        }

        if (verify.TimedOut)
        {
            return TimeoutResult(target.RuleName);
        }

        if (!verify.Succeeded)
        {
            return new FirewallEnforcementResult(
                FirewallEnforcementOutcome.Failed,
                "The iptables add command returned success, but read-back did not confirm the rule.",
                target.RuleName);
        }

        return new FirewallEnforcementResult(
            FirewallEnforcementOutcome.Verified,
            "The NetSentinel iptables rule was added and verified by read-back.",
            target.RuleName);
    }

    private async Task<FirewallEnforcementResult?> EnsureLinuxChainAsync(
        CancellationToken cancellationToken)
    {
        var chainExists = await RunIptablesAsync(
            ["-S", LinuxChain],
            cancellationToken);

        if (chainExists.StartError != null)
        {
            return MapStartError(chainExists, "iptables");
        }

        if (chainExists.TimedOut)
        {
            return TimeoutResult(LinuxChain);
        }

        if (IsPrivilegeFailure(chainExists))
        {
            return PrivilegeResult(LinuxChain);
        }

        if (!chainExists.Succeeded)
        {
            var create = await RunIptablesAsync(
                ["-N", LinuxChain],
                cancellationToken);

            if (create.StartError != null)
            {
                return MapStartError(create, "iptables");
            }

            if (create.TimedOut)
            {
                return TimeoutResult(LinuxChain);
            }

            if (!create.Succeeded &&
                !CombineOutput(create).Contains(
                    "already exists",
                    StringComparison.OrdinalIgnoreCase))
            {
                return MapCommandFailure(
                    create,
                    "Creating the NetSentinel iptables chain",
                    LinuxChain);
            }
        }

        var jumpExists = await RunIptablesAsync(
            ["-C", "INPUT", "-j", LinuxChain],
            cancellationToken);

        if (jumpExists.StartError != null)
        {
            return MapStartError(jumpExists, "iptables");
        }

        if (jumpExists.TimedOut)
        {
            return TimeoutResult(LinuxChain);
        }

        if (IsPrivilegeFailure(jumpExists))
        {
            return PrivilegeResult(LinuxChain);
        }

        if (!jumpExists.Succeeded)
        {
            var createJump = await RunIptablesAsync(
                ["-I", "INPUT", "1", "-j", LinuxChain],
                cancellationToken);

            if (createJump.StartError != null)
            {
                return MapStartError(createJump, "iptables");
            }

            if (createJump.TimedOut)
            {
                return TimeoutResult(LinuxChain);
            }

            if (!createJump.Succeeded)
            {
                return MapCommandFailure(
                    createJump,
                    "Attaching the NetSentinel chain to INPUT",
                    LinuxChain);
            }
        }

        return null;
    }

    private async Task<FirewallEnforcementResult> UnblockLinuxAsync(
        FirewallTarget target,
        CancellationToken cancellationToken)
    {
        var chainExists = await RunIptablesAsync(
            ["-S", LinuxChain],
            cancellationToken);

        if (chainExists.StartError != null)
        {
            return MapStartError(chainExists, "iptables");
        }

        if (chainExists.TimedOut)
        {
            return TimeoutResult(target.RuleName);
        }

        if (IsPrivilegeFailure(chainExists))
        {
            return PrivilegeResult(target.RuleName);
        }

        if (!chainExists.Succeeded)
        {
            return new FirewallEnforcementResult(
                FirewallEnforcementOutcome.AlreadyAbsent,
                "No NetSentinel iptables chain is present for this address.",
                target.RuleName);
        }

        var check = await RunIptablesAsync(
            ["-C", LinuxChain, "-s", target.FirewallValue, "-j", "DROP"],
            cancellationToken);

        if (check.StartError != null)
        {
            return MapStartError(check, "iptables");
        }

        if (check.TimedOut)
        {
            return TimeoutResult(target.RuleName);
        }

        if (IsPrivilegeFailure(check))
        {
            return PrivilegeResult(target.RuleName);
        }

        if (!check.Succeeded)
        {
            return new FirewallEnforcementResult(
                FirewallEnforcementOutcome.AlreadyAbsent,
                "No NetSentinel iptables rule targeted this address.",
                target.RuleName);
        }

        var delete = await RunIptablesAsync(
            ["-D", LinuxChain, "-s", target.FirewallValue, "-j", "DROP"],
            cancellationToken);

        if (delete.StartError != null)
        {
            return MapStartError(delete, "iptables");
        }

        if (delete.TimedOut)
        {
            return TimeoutResult(target.RuleName);
        }

        if (!delete.Succeeded)
        {
            return MapCommandFailure(
                delete,
                "Deleting the NetSentinel iptables rule",
                target.RuleName);
        }

        var verify = await RunIptablesAsync(
            ["-C", LinuxChain, "-s", target.FirewallValue, "-j", "DROP"],
            cancellationToken);

        if (verify.StartError != null)
        {
            return MapStartError(verify, "iptables");
        }

        if (verify.TimedOut)
        {
            return TimeoutResult(target.RuleName);
        }

        if (verify.Succeeded)
        {
            return new FirewallEnforcementResult(
                FirewallEnforcementOutcome.Failed,
                "The iptables delete command completed, but read-back still finds the rule.",
                target.RuleName);
        }

        return new FirewallEnforcementResult(
            FirewallEnforcementOutcome.Removed,
            "The NetSentinel iptables rule was deleted and read-back no longer finds it.",
            target.RuleName);
    }

    // ---------------------------------------------------------------
    // Command helpers
    // ---------------------------------------------------------------

    private Task<FirewallCommandResult> RunNetshAsync(
        IReadOnlyList<string> arguments,
        CancellationToken cancellationToken) =>
        _runner.RunAsync(
            "netsh",
            arguments,
            CommandTimeout,
            cancellationToken);

    private Task<FirewallCommandResult> RunIptablesAsync(
        IReadOnlyList<string> arguments,
        CancellationToken cancellationToken)
    {
        var args = new List<string> { "-w", "5" };
        args.AddRange(arguments);

        return _runner.RunAsync(
            "iptables",
            args,
            CommandTimeout,
            cancellationToken);
    }

    private FirewallEnforcementResult MapCommandFailure(
        FirewallCommandResult result,
        string action,
        string? ruleName)
    {
        if (IsPrivilegeFailure(result))
        {
            return PrivilegeResult(ruleName);
        }

        var detail = CombineOutput(result);
        if (string.IsNullOrWhiteSpace(detail))
        {
            detail = $"process exited with code {result.ExitCode}";
        }

        _logger.LogWarning(
            "{Action} failed for NetSentinel firewall rule {RuleName}: {Detail}",
            action,
            ruleName,
            detail);

        return new FirewallEnforcementResult(
            FirewallEnforcementOutcome.Failed,
            $"{action} failed: {Truncate(detail, 300)}",
            ruleName);
    }

    private static FirewallEnforcementResult MapStartError(
        FirewallCommandResult result,
        string executable)
    {
        var error = result.StartError ?? string.Empty;
        var notInstalled =
            error.Contains("cannot find", StringComparison.OrdinalIgnoreCase) ||
            error.Contains("not found", StringComparison.OrdinalIgnoreCase) ||
            error.Contains("no such file", StringComparison.OrdinalIgnoreCase);

        return notInstalled
            ? new FirewallEnforcementResult(
                FirewallEnforcementOutcome.NotInstalled,
                $"{executable} is not installed or could not be located. No firewall change was made.")
            : new FirewallEnforcementResult(
                FirewallEnforcementOutcome.Failed,
                $"Unable to start {executable}. No firewall change was verified.");
    }

    private static FirewallEnforcementResult PrivilegeResult(string? ruleName) =>
        new(
            FirewallEnforcementOutcome.PrivilegeRequired,
            "The operating system rejected the firewall operation because elevated privileges are required. Nothing was marked as blocked.",
            ruleName);

    private static FirewallEnforcementResult TimeoutResult(string? ruleName) =>
        new(
            FirewallEnforcementOutcome.TimedOut,
            "The operating system firewall command timed out. Enforcement was not verified.",
            ruleName);

    private static FirewallEnforcementResult UnsupportedResult() =>
        new(
            FirewallEnforcementOutcome.Unsupported,
            "NetSentinel-managed firewall enforcement is implemented for Windows and Linux only. No rule was changed on this platform.");

    private static bool IsPrivilegeFailure(FirewallCommandResult result)
    {
        var output = $"{result.StandardError} {result.StandardOutput}";
        return output.Contains("access is denied", StringComparison.OrdinalIgnoreCase) ||
               output.Contains("requires elevation", StringComparison.OrdinalIgnoreCase) ||
               output.Contains("requires administrator", StringComparison.OrdinalIgnoreCase) ||
               output.Contains("permission denied", StringComparison.OrdinalIgnoreCase) ||
               output.Contains("operation not permitted", StringComparison.OrdinalIgnoreCase) ||
               output.Contains("must be root", StringComparison.OrdinalIgnoreCase);
    }

    private static string CombineOutput(FirewallCommandResult result)
    {
        var output = string.IsNullOrWhiteSpace(result.StandardError)
            ? result.StandardOutput
            : $"{result.StandardError} {result.StandardOutput}";

        return output.Trim();
    }

    private static string Truncate(string value, int maxLength) =>
        value.Length <= maxLength ? value : value[..maxLength];

    private Task AuditFirewallResultAsync(
        string action,
        FirewallTarget target,
        string ruleName,
        string message)
    {
        // Rule names and normalized addresses are safe operational metadata.
        // No credentials, keys, or command output are written here.
        _logger.LogInformation(
            "Firewall action {Action} for {Target} using rule {RuleName}: {Message}",
            action,
            target.Canonical,
            ruleName,
            message);

        return Task.CompletedTask;
    }
}
