using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using NetSentinel.API.DTOs.Analysis;
using NetSentinel.API.DTOs.Capture;
using NetSentinel.API.Models.Settings;
using NetSentinel.API.Services;
using NetSentinel.API.Services.Interfaces;

namespace NetSentinel.API.Controllers;

/// <summary>
/// Agent-only capture and offline-analysis endpoints. These routes require the
/// shared Agent API key, never a user JWT, and perform no shell or filesystem
/// execution on the backend.
/// </summary>
[ApiController]
[AllowAnonymous]
[Route("api/agent")]
public class AgentController : AgentEndpointController
{
    private readonly ICaptureService _captureService;
    private readonly IAnalysisService _analysisService;
    private readonly IdsSettings _settings;
    private readonly ILogger<AgentController> _logger;

    public AgentController(
        ICaptureService captureService,
        IAnalysisService analysisService,
        IOptions<IdsSettings> settings,
        ILogger<AgentController> logger)
    {
        _captureService = captureService;
        _analysisService = analysisService;
        _settings = settings.Value;
        _logger = logger;
    }

    [HttpPost("captures/claim")]
    public async Task<ActionResult<AgentCaptureJobResponse>> ClaimCapture(
        [FromBody] AgentClaimRequest request,
        CancellationToken cancellationToken)
    {
        if (RejectUnauthorizedAgent(_settings) is { } failure)
        {
            return failure;
        }

        var job = await _captureService.ClaimNextAsync(
            request?.SensorId ?? string.Empty,
            cancellationToken);

        return job == null ? NoContent() : Ok(job);
    }

    [HttpPost("captures/{id:guid}/progress")]
    public async Task<ActionResult<AgentCaptureProgressResponse>> CaptureProgress(
        Guid id,
        [FromBody] AgentCaptureProgressRequest request,
        CancellationToken cancellationToken)
    {
        if (RejectUnauthorizedAgent(_settings) is { } failure)
        {
            return failure;
        }

        try
        {
            return Ok(
                await _captureService.ReportProgressAsync(
                    request?.SensorId ?? string.Empty,
                    id,
                    request!,
                    cancellationToken));
        }
        catch (CaptureConflictException exception)
        {
            return Conflict(new { message = exception.Message });
        }
    }

    [HttpPost("captures/{id:guid}/artifact")]
    [RequestSizeLimit(320L * 1024 * 1024)]
    [RequestFormLimits(MultipartBodyLengthLimit = 320L * 1024 * 1024)]
    [Consumes("multipart/form-data")]
    public async Task<ActionResult<CaptureJobResponse>> UploadCaptureArtifact(
        Guid id,
        [FromForm] string? sensorId,
        [FromForm] string? sha256,
        IFormFile? file,
        CancellationToken cancellationToken)
    {
        if (RejectUnauthorizedAgent(_settings) is { } failure)
        {
            return failure;
        }

        if (file == null || file.Length == 0)
        {
            return BadRequest(new
            {
                message = "A non-empty capture file is required."
            });
        }

        try
        {
            await using var stream = file.OpenReadStream();

            return Ok(
                await _captureService.UploadArtifactAsync(
                    sensorId ?? string.Empty,
                    id,
                    stream,
                    file.FileName,
                    sha256,
                    cancellationToken));
        }
        catch (CaptureValidationException exception)
        {
            return BadRequest(new { message = exception.Message });
        }
        catch (CaptureConflictException exception)
        {
            return Conflict(new { message = exception.Message });
        }
        catch (Exception exception)
        {
            _logger.LogError(
                exception,
                "Agent capture artifact upload failed for job {JobId}.",
                id);

            return StatusCode(
                StatusCodes.Status500InternalServerError,
                new
                {
                    message =
                        "The capture artifact could not be stored. Review the backend log for details."
                });
        }
    }

    [HttpPost("captures/{id:guid}/fail")]
    public async Task<IActionResult> FailCapture(
        Guid id,
        [FromBody] AgentCaptureFailRequest request,
        CancellationToken cancellationToken)
    {
        if (RejectUnauthorizedAgent(_settings) is { } failure)
        {
            return failure;
        }

        await _captureService.FailAsync(
            request?.SensorId ?? string.Empty,
            id,
            request?.Error,
            cancellationToken);

        return NoContent();
    }

    [HttpPost("analysis/claim")]
    public async Task<ActionResult<AgentAnalysisJobResponse>> ClaimAnalysis(
        [FromBody] AgentClaimRequest request,
        CancellationToken cancellationToken)
    {
        if (RejectUnauthorizedAgent(_settings) is { } failure)
        {
            return failure;
        }

        var job = await _analysisService.ClaimNextAsync(
            request?.SensorId ?? string.Empty,
            cancellationToken);

        return job == null ? NoContent() : Ok(job);
    }

    [HttpPost("analysis/{id:guid}/progress")]
    public async Task<ActionResult<AgentAnalysisProgressResponse>> AnalysisProgress(
        Guid id,
        [FromBody] AgentAnalysisProgressRequest request,
        CancellationToken cancellationToken)
    {
        if (RejectUnauthorizedAgent(_settings) is { } failure)
        {
            return failure;
        }

        try
        {
            return Ok(
                await _analysisService.ReportProgressAsync(
                    request?.SensorId ?? string.Empty,
                    id,
                    request!,
                    cancellationToken));
        }
        catch (AnalysisConflictException exception)
        {
            return Conflict(new { message = exception.Message });
        }
    }

    [HttpGet("analysis/{id:guid}/source")]
    public async Task<IActionResult> DownloadAnalysisSource(
        Guid id,
        [FromQuery] string? sensorId,
        CancellationToken cancellationToken)
    {
        if (RejectUnauthorizedAgent(_settings) is { } failure)
        {
            return failure;
        }

        var source = await _analysisService.GetSourceFileAsync(
            sensorId ?? string.Empty,
            id,
            cancellationToken);

        if (source == null)
        {
            return NotFound(new
            {
                message = "The analysis source file is not available for this job."
            });
        }

        return PhysicalFile(
            source.AbsolutePath,
            "application/vnd.tcpdump.pcap",
            source.FileName,
            enableRangeProcessing: true);
    }

    [HttpPost("analysis/{id:guid}/complete")]
    public async Task<ActionResult<AnalysisJobResponse>> CompleteAnalysis(
        Guid id,
        [FromBody] AgentAnalysisCompleteRequest request,
        CancellationToken cancellationToken)
    {
        if (RejectUnauthorizedAgent(_settings) is { } failure)
        {
            return failure;
        }

        try
        {
            return Ok(
                await _analysisService.CompleteAsync(
                    request?.SensorId ?? string.Empty,
                    id,
                    request!,
                    cancellationToken));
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

    [HttpPost("analysis/{id:guid}/fail")]
    public async Task<IActionResult> FailAnalysis(
        Guid id,
        [FromBody] AgentAnalysisFailRequest request,
        CancellationToken cancellationToken)
    {
        if (RejectUnauthorizedAgent(_settings) is { } failure)
        {
            return failure;
        }

        await _analysisService.FailAsync(
            request?.SensorId ?? string.Empty,
            id,
            request?.Error,
            cancellationToken);

        return NoContent();
    }

    [HttpPost("analysis/{id:guid}/cancelled")]
    public async Task<IActionResult> MarkAnalysisCancelled(
        Guid id,
        [FromBody] AgentAnalysisCancelRequest request,
        CancellationToken cancellationToken)
    {
        if (RejectUnauthorizedAgent(_settings) is { } failure)
        {
            return failure;
        }

        try
        {
            await _analysisService.MarkCancelledAsync(
                request?.SensorId ?? string.Empty,
                id,
                request?.Reason,
                cancellationToken);

            return NoContent();
        }
        catch (AnalysisConflictException exception)
        {
            return Conflict(new { message = exception.Message });
        }
    }
}
