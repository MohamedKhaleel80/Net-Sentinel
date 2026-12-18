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
public class ArtifactsController : ControllerBase
{
    private const long MaxMultipartBytes =
        AnalysisTransportLimits.MaxMultipartBytes;

    private readonly IArtifactService _artifactService;

    public ArtifactsController(IArtifactService artifactService)
    {
        _artifactService = artifactService;
    }

    [HttpGet]
    public async Task<ActionResult<IReadOnlyList<ArtifactResponse>>> GetAll(
        CancellationToken cancellationToken)
    {
        return Ok(
            await _artifactService.GetArtifactsAsync(
                GetUserId(),
                cancellationToken));
    }

    [HttpGet("paged")]
    public async Task<ActionResult<PagedResponse<ArtifactResponse>>> GetPaged(
        [FromQuery] int page = 1,
        [FromQuery] int pageSize = 25,
        [FromQuery] string? kind = null,
        CancellationToken cancellationToken = default)
    {
        try
        {
            return Ok(
                await _artifactService.GetArtifactsPagedAsync(
                    GetUserId(),
                    page,
                    pageSize,
                    kind,
                    cancellationToken));
        }
        catch (AnalysisValidationException exception)
        {
            return BadRequest(new { message = exception.Message });
        }
    }

    [HttpGet("{id:guid}")]
    public async Task<ActionResult<ArtifactResponse>> Get(
        Guid id,
        CancellationToken cancellationToken)
    {
        var artifact = await _artifactService.GetArtifactAsync(
            id,
            GetUserId(),
            cancellationToken);

        return artifact == null
            ? NotFound(new { message = "Capture artifact not found." })
            : Ok(artifact);
    }

    [HttpPost]
    [Authorize(Roles = "Admin,SecurityAnalyst")]
    [RequestSizeLimit(MaxMultipartBytes)]
    [RequestFormLimits(MultipartBodyLengthLimit = MaxMultipartBytes)]
    [Consumes("multipart/form-data")]
    public async Task<ActionResult<ArtifactResponse>> Upload(
        IFormFile? file,
        CancellationToken cancellationToken)
    {
        if (file == null || file.Length == 0)
        {
            return BadRequest(new
            {
                message = "Select a non-empty .pcap or .pcapng file."
            });
        }

        try
        {
            var extension = Path.GetExtension(file.FileName)
                .ToLowerInvariant();

            if (extension is not ".pcap" and not ".pcapng")
            {
                return BadRequest(new
                {
                    message = "Only .pcap and .pcapng files are supported."
                });
            }

            await using var stream = file.OpenReadStream();

            var artifact = await _artifactService.UploadAsync(
                stream,
                file.FileName,
                file.Length,
                GetUserId(),
                HttpContext.Connection.RemoteIpAddress?.ToString(),
                cancellationToken);

            return Ok(artifact);
        }
        catch (StorageQuotaException exception)
        {
            return StatusCode(
                StatusCodes.Status413PayloadTooLarge,
                new { message = exception.Message });
        }
        catch (AnalysisValidationException exception)
        {
            return BadRequest(new { message = exception.Message });
        }
    }

    [HttpDelete("{id:guid}")]
    [Authorize(Roles = "Admin,SecurityAnalyst")]
    public async Task<IActionResult> Delete(
        Guid id,
        CancellationToken cancellationToken)
    {
        try
        {
            var deleted = await _artifactService.DeleteAsync(
                id,
                GetUserId(),
                HttpContext.Connection.RemoteIpAddress?.ToString(),
                cancellationToken);

            return deleted
                ? NoContent()
                : NotFound(new { message = "Capture artifact not found." });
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
