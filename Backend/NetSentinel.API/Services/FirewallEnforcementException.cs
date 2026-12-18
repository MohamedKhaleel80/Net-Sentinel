using NetSentinel.API.DTOs.BlockedIps;
using NetSentinel.API.Services.Firewall;

namespace NetSentinel.API.Services;

public sealed class FirewallEnforcementException : Exception
{
    public FirewallEnforcementException(
        FirewallEnforcementOutcome outcome,
        string message,
        int? recordId = null,
        BlockedIpResponse? record = null)
        : base(message)
    {
        Outcome = outcome;
        RecordId = recordId;
        Record = record;
    }

    public FirewallEnforcementOutcome Outcome { get; }

    public int? RecordId { get; }

    public BlockedIpResponse? Record { get; }
}
