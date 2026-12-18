using NetSentinel.API.DTOs.Analysis;
using NetSentinel.API.DTOs.Common;

namespace NetSentinel.API.Services.Interfaces;

public interface IArtifactService
{
    Task<IReadOnlyList<ArtifactResponse>> GetArtifactsAsync(
        int? userId,
        CancellationToken cancellationToken = default);

    Task<PagedResponse<ArtifactResponse>> GetArtifactsPagedAsync(
        int? userId,
        int page,
        int pageSize,
        string? kind,
        CancellationToken cancellationToken = default);

    Task<ArtifactResponse?> GetArtifactAsync(
        Guid id,
        int? userId,
        CancellationToken cancellationToken = default);

    Task<ArtifactResponse> UploadAsync(
        Stream stream,
        string? fileName,
        long? contentLength,
        int? userId,
        string? ipAddress,
        CancellationToken cancellationToken = default);

    Task<bool> DeleteAsync(
        Guid id,
        int? userId,
        string? ipAddress,
        CancellationToken cancellationToken = default);

    Task<AnalysisCapabilitiesResponse> GetCapabilitiesAsync(
        CancellationToken cancellationToken = default);
}

public interface IAnalysisService
{
    Task<AnalysisJobResponse> CreateAsync(
        Guid artifactId,
        int? userId,
        string? ipAddress,
        CancellationToken cancellationToken = default);

    Task<IReadOnlyList<AnalysisJobResponse>> GetJobsAsync(
        int? userId,
        CancellationToken cancellationToken = default);

    Task<PagedResponse<AnalysisJobResponse>> GetJobsPagedAsync(
        int? userId,
        int page,
        int pageSize,
        string? status,
        Guid? artifactId,
        CancellationToken cancellationToken = default);

    Task<AnalysisQueueCounts> GetQueueCountsAsync(
        int? userId,
        CancellationToken cancellationToken = default);

    Task<AnalysisJobResponse?> GetJobAsync(
        Guid id,
        int? userId,
        CancellationToken cancellationToken = default);

    Task<AnalysisJobResponse?> CancelAsync(
        Guid id,
        int? userId,
        string? ipAddress,
        CancellationToken cancellationToken = default);

    Task<AgentAnalysisJobResponse?> ClaimNextAsync(
        string sensorId,
        CancellationToken cancellationToken = default);

    Task<AgentAnalysisProgressResponse> ReportProgressAsync(
        string sensorId,
        Guid id,
        AgentAnalysisProgressRequest request,
        CancellationToken cancellationToken = default);

    Task<AnalysisSourceFile?> GetSourceFileAsync(
        string sensorId,
        Guid id,
        CancellationToken cancellationToken = default);

    Task<AnalysisJobResponse> CompleteAsync(
        string sensorId,
        Guid id,
        AgentAnalysisCompleteRequest request,
        CancellationToken cancellationToken = default);

    Task FailAsync(
        string sensorId,
        Guid id,
        string? error,
        CancellationToken cancellationToken = default);

    Task MarkCancelledAsync(
        string sensorId,
        Guid id,
        string? reason,
        CancellationToken cancellationToken = default);

    Task CleanupStaleJobsAsync(
        CancellationToken cancellationToken = default);
}

public sealed record AnalysisSourceFile(
    string AbsolutePath,
    string FileName,
    long SizeBytes);

public sealed record AnalysisQueueCounts(
    int Queued,
    int Pending,
    int Processing);

public sealed class AnalysisValidationException : Exception
{
    public AnalysisValidationException(string message)
        : base(message)
    {
    }
}

public sealed class AnalysisNotFoundException : Exception
{
    public AnalysisNotFoundException(string message)
        : base(message)
    {
    }
}

public sealed class AnalysisConflictException : Exception
{
    public AnalysisConflictException(string message)
        : base(message)
    {
    }
}
