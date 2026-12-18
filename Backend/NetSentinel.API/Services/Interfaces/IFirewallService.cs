using NetSentinel.API.Services.Firewall;

namespace NetSentinel.API.Services.Interfaces;

public interface IFirewallService
{
    Task<FirewallEnforcementResult> BlockIpAsync(
        string ipAddress,
        CancellationToken cancellationToken = default);

    Task<FirewallEnforcementResult> UnblockIpAsync(
        string ipAddress,
        CancellationToken cancellationToken = default);
}
