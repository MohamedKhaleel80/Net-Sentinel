using NetSentinel.Ntopng.Models.Traffic;

namespace NetSentinel.Ntopng.Services;

public interface INtopngClient
{
    Task<TrafficSummaryDto> GetTrafficSummaryAsync(CancellationToken ct = default);
    Task<PagedResult<NetworkHostDto>> GetActiveHostsAsync(int page, int pageSize, CancellationToken ct = default);
    Task<PagedResult<TrafficFlowDto>> GetActiveFlowsAsync(int page, int pageSize, CancellationToken ct = default);
    Task<IReadOnlyList<TrafficProtocolDto>> GetProtocolStatsAsync(CancellationToken ct = default);
    Task<NtopngHealthDto> CheckHealthAsync(CancellationToken ct = default);
}
