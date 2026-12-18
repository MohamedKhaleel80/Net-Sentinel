namespace NetSentinel.API.Services.Firewall;

public enum FirewallEnforcementOutcome
{
    Verified,
    AlreadyApplied,
    Removed,
    AlreadyAbsent,
    Unsupported,
    NotInstalled,
    PrivilegeRequired,
    Failed,
    TimedOut
}

public sealed record FirewallEnforcementResult(
    FirewallEnforcementOutcome Outcome,
    string Message,
    string? RuleName = null)
{
    public bool IsSuccess => Outcome is
        FirewallEnforcementOutcome.Verified or
        FirewallEnforcementOutcome.AlreadyApplied or
        FirewallEnforcementOutcome.Removed or
        FirewallEnforcementOutcome.AlreadyAbsent;

    public bool IsVerified => Outcome is
        FirewallEnforcementOutcome.Verified or
        FirewallEnforcementOutcome.AlreadyApplied;
}
