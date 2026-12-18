using NetSentinel.API.DTOs.Capture;

namespace NetSentinel.API.Services.Interfaces;

public interface ICaptureService
{
    Task<CaptureInterfaceResponse> GetInterfacesAsync(
        CancellationToken cancellationToken = default);

    Task<CaptureJobResponse> CreateAsync(
        CreateCaptureJobRequest request,
        int? userId,
        string? ipAddress,
        CancellationToken cancellationToken = default);

    Task<IReadOnlyList<CaptureJobResponse>> GetJobsAsync(
        int? userId,
        CancellationToken cancellationToken = default);

    Task<CaptureJobResponse?> GetJobAsync(
        Guid id,
        int? userId,
        CancellationToken cancellationToken = default);

    Task<CaptureJobResponse?> RequestStopAsync(
        Guid id,
        int? userId,
        string? ipAddress,
        CancellationToken cancellationToken = default);

    Task<AgentCaptureJobResponse?> ClaimNextAsync(
        string sensorId,
        CancellationToken cancellationToken = default);

    Task<AgentCaptureProgressResponse> ReportProgressAsync(
        string sensorId,
        Guid id,
        AgentCaptureProgressRequest request,
        CancellationToken cancellationToken = default);

    Task<CaptureJobResponse> UploadArtifactAsync(
        string sensorId,
        Guid id,
        Stream stream,
        string? fileName,
        string? sha256,
        CancellationToken cancellationToken = default);

    Task FailAsync(
        string sensorId,
        Guid id,
        string? error,
        CancellationToken cancellationToken = default);

    Task CleanupStaleJobsAsync(
        CancellationToken cancellationToken = default);
}

public sealed class CaptureValidationException : Exception
{
    public CaptureValidationException(string message)
        : base(message)
    {
    }
}

public sealed class CaptureAgentUnavailableException : Exception
{
    public CaptureAgentUnavailableException(string message)
        : base(message)
    {
    }
}

public sealed class CaptureConflictException : Exception
{
    public CaptureConflictException(string message)
        : base(message)
    {
    }
}
