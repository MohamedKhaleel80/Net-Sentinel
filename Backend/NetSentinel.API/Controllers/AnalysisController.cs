using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using NetSentinel.API.DTOs.Analysis;
using NetSentinel.API.DTOs.Common;
using NetSentinel.API.Services;
using NetSentinel.API.Services.Interfaces;

namespace NetSentinel.API.Controllers;

[ApiController]
[Route("api/[controller]")]
[Authorize]
public class AnalysisController : ControllerBase
{
    private readonly IAnalysisService _analysisService;
    private readonly IArtifactService _artifactService;
    private readonly ICaptureService _captureService;

    public AnalysisController(
        IAnalysisService analysisService,
        IArtifactService artifactService,
        ICaptureService captureService)
    {
        _analysisService = analysisService;
        _artifactService = artifactService;
        _captureService = captureService;
    }

    [HttpGet("capabilities")]
    public async Task<ActionResult<AnalysisCapabilitiesResponse>> GetCapabilities(
        CancellationToken cancellationToken)
    {
        return Ok(
            await _artifactService.GetCapabilitiesAsync(
                cancellationToken));
    }

    [HttpPost("jobs")]
    [Authorize(Roles = "Admin,SecurityAnalyst")]
    public async Task<ActionResult<AnalysisJobResponse>> Create(
        [FromBody] CreateAnalysisJobRequest request,
        CancellationToken cancellationToken)
    {
        if (request == null || request.ArtifactId == Guid.Empty)
        {
            return BadRequest(new
            {
                message = "A valid artifactId is required."
            });
        }

        try
        {
            return Ok(
                await _analysisService.CreateAsync(
                    request.ArtifactId,
                    GetUserId(),
                    HttpContext.Connection.RemoteIpAddress?.ToString(),
                    cancellationToken));
        }
        catch (AnalysisNotFoundException exception)
        {
            return NotFound(new { message = exception.Message });
        }
        catch (AnalysisValidationException exception)
        {
            return BadRequest(new { message = exception.Message });
        }
        catch (AnalysisConflictException exception)
        {
            return Conflict(new { message = exception.Message });
        }
    }

    [HttpGet("availability")]
    public async Task<ActionResult<AnalysisAvailabilityResponse>> GetAvailability(
        CancellationToken cancellationToken)
    {
        var capture = await _captureService.GetInterfacesAsync(
            cancellationToken);
        var counts = await _analysisService.GetQueueCountsAsync(
            GetUserId(),
            cancellationToken);

        var engineReady =
            capture.AgentAvailable &&
            !string.IsNullOrWhiteSpace(capture.EngineVersion);

        var message = !capture.AgentAvailable
            ? "The Windows Agent is offline. Uploads are kept, but offline analysis starts only when the Agent is online."
            : !engineReady
                ? "The Agent is online but has not reported Suricata readiness yet."
                : "The Agent is online and ready to process offline PCAP analysis. Live monitoring and live capture are separate features.";

        var engineMessage = !capture.AgentAvailable
            ? "Offline analysis requires the Agent to be online when the job is processed."
            : string.IsNullOrWhiteSpace(capture.EngineVersion)
                ? "The Agent is online but has not reported a Suricata version yet."
                : $"Suricata {capture.EngineVersion} is reported. Live engine state: {capture.SensorStatus ?? "Unknown"}. Offline analysis does not require live capture or an Npcap adapter.";

        return Ok(new AnalysisAvailabilityResponse
        {
            AgentAvailable = capture.AgentAvailable,
            SensorId = capture.SensorId,
            SensorName = capture.SensorName,
            AgentStatus = capture.AgentStatus,
            SensorStatus = capture.SensorStatus,
            HostName = capture.HostName,
            AgentVersion = capture.AgentVersion,
            LastHeartbeatAtUtc = capture.LastHeartbeatAtUtc,
            HeartbeatAgeSeconds = capture.HeartbeatAgeSeconds,
            HeartbeatIsCurrent = capture.HeartbeatIsCurrent,
            Engine = capture.Engine,
            EngineVersion = capture.EngineVersion,
            EngineReady = engineReady,
            EngineMessage = engineMessage,
            QueuedJobCount = counts.Queued,
            PendingJobCount = counts.Pending,
            ProcessingJobCount = counts.Processing,
            Message = message,
            CheckedAtUtc = capture.CheckedAtUtc
        });
    }

    [HttpGet("jobs/paged")]
    public async Task<ActionResult<PagedResponse<AnalysisJobResponse>>> GetJobsPaged(
        [FromQuery] int page = 1,
        [FromQuery] int pageSize = 25,
        [FromQuery] string? status = null,
        [FromQuery] Guid? artifactId = null,
        CancellationToken cancellationToken = default)
    {
        try
        {
            return Ok(
                await _analysisService.GetJobsPagedAsync(
                    GetUserId(),
                    page,
                    pageSize,
                    status,
                    artifactId,
                    cancellationToken));
        }
        catch (AnalysisValidationException exception)
        {
            return BadRequest(new { message = exception.Message });
        }
    }

    [HttpGet("jobs")]
    public async Task<ActionResult<IReadOnlyList<AnalysisJobResponse>>> GetJobs(
        CancellationToken cancellationToken)
    {
        return Ok(
            await _analysisService.GetJobsAsync(
                GetUserId(),
                cancellationToken));
    }

    [HttpGet("jobs/{id:guid}")]
    public async Task<ActionResult<AnalysisJobResponse>> GetJob(
        Guid id,
        CancellationToken cancellationToken)
    {
        var job = await _analysisService.GetJobAsync(
            id,
            GetUserId(),
            cancellationToken);

        return job == null
            ? NotFound(new { message = "Analysis job not found." })
            : Ok(job);
    }

    [HttpPost("jobs/{id:guid}/cancel")]
    [Authorize(Roles = "Admin,SecurityAnalyst")]
    public async Task<ActionResult<AnalysisJobResponse>> Cancel(
        Guid id,
        CancellationToken cancellationToken)
    {
        try
        {
            var job = await _analysisService.CancelAsync(
                id,
                GetUserId(),
                HttpContext.Connection.RemoteIpAddress?.ToString(),
                cancellationToken);

            return job == null
                ? NotFound(new { message = "Analysis job not found." })
                : Ok(job);
        }
        catch (AnalysisConflictException exception)
        {
            return Conflict(new { message = exception.Message });
        }
    }

    private int? GetUserId() =>
        int.TryParse(
            User.FindFirstValue(ClaimTypes.NameIdentifier),
            out var userId)
            ? userId
            : null;
}
