using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using NetSentinel.API.DTOs.Capture;
using NetSentinel.API.Services;
using NetSentinel.API.Services.Interfaces;

namespace NetSentinel.API.Controllers;

[ApiController]
[Route("api/[controller]")]
[Authorize]
public class CaptureController : ControllerBase
{
    private readonly ICaptureService _captureService;

    public CaptureController(ICaptureService captureService)
    {
        _captureService = captureService;
    }

    [HttpGet("interfaces")]
    public async Task<ActionResult<CaptureInterfaceResponse>> GetInterfaces(
        CancellationToken cancellationToken)
    {
        return Ok(
            await _captureService.GetInterfacesAsync(
                cancellationToken));
    }

    [HttpPost("jobs")]
    [Authorize(Roles = "Admin,SecurityAnalyst")]
    public async Task<ActionResult<CaptureJobResponse>> Create(
        [FromBody] CreateCaptureJobRequest request,
        CancellationToken cancellationToken)
    {
        try
        {
            return Ok(
                await _captureService.CreateAsync(
                    request,
                    GetUserId(),
                    HttpContext.Connection.RemoteIpAddress?.ToString(),
                    cancellationToken));
        }
        catch (CaptureValidationException exception)
        {
            return BadRequest(new { message = exception.Message });
        }
        catch (CaptureAgentUnavailableException exception)
        {
            return StatusCode(
                StatusCodes.Status503ServiceUnavailable,
                new { message = exception.Message });
        }
        catch (CaptureConflictException exception)
        {
            return Conflict(new { message = exception.Message });
        }
    }

    [HttpGet("jobs")]
    public async Task<ActionResult<IReadOnlyList<CaptureJobResponse>>> GetJobs(
        CancellationToken cancellationToken)
    {
        return Ok(
            await _captureService.GetJobsAsync(
                GetUserId(),
                cancellationToken));
    }

    [HttpGet("jobs/{id:guid}")]
    public async Task<ActionResult<CaptureJobResponse>> GetJob(
        Guid id,
        CancellationToken cancellationToken)
    {
        var job = await _captureService.GetJobAsync(
            id,
            GetUserId(),
            cancellationToken);

        return job == null
            ? NotFound(new { message = "Capture job not found." })
            : Ok(job);
    }

    [HttpPost("jobs/{id:guid}/stop")]
    [Authorize(Roles = "Admin,SecurityAnalyst")]
    public async Task<ActionResult<CaptureJobResponse>> Stop(
        Guid id,
        CancellationToken cancellationToken)
    {
        var job = await _captureService.RequestStopAsync(
            id,
            GetUserId(),
            HttpContext.Connection.RemoteIpAddress?.ToString(),
            cancellationToken);

        return job == null
            ? NotFound(new { message = "Capture job not found." })
            : Ok(job);
    }

    private int? GetUserId() =>
        int.TryParse(
            User.FindFirstValue(ClaimTypes.NameIdentifier),
            out var userId)
            ? userId
            : null;
}
