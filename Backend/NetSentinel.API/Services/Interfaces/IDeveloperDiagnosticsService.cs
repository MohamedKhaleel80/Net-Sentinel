using NetSentinel.API.DTOs.Developer;

namespace NetSentinel.API.Services.Interfaces;

public interface IDeveloperDiagnosticsService
{
    Task<DeveloperDiagnosticsResponse> GetAsync(
        CancellationToken cancellationToken = default);
}
