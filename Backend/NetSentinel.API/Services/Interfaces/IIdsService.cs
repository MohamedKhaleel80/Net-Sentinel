using NetSentinel.API.DTOs.Ids;

namespace NetSentinel.API.Services.Interfaces;

public interface IIdsService
{
    Task<IdsIngestionResponse> IngestAsync(
        IdsEventBatchRequest request,
        CancellationToken cancellationToken = default);

    Task<IdsHeartbeatResponse> HeartbeatAsync(
        IdsHeartbeatRequest request,
        CancellationToken cancellationToken = default);

    Task<IReadOnlyList<SensorResponse>> GetSensorsAsync(
        CancellationToken cancellationToken = default);

    Task<IdsStatusResponse> GetStatusAsync(
        CancellationToken cancellationToken = default);

    Task<SensorResponse?> SetDesiredInterfaceAsync(
        string sensorId,
        IdsInterfaceSelectionRequest request,
        int? userId,
        string? ipAddress,
        CancellationToken cancellationToken = default);
}
