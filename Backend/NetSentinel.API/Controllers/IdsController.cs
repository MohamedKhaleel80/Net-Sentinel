using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using NetSentinel.API.DTOs.Ids;
using NetSentinel.API.Models.Settings;
using NetSentinel.API.Services;
using NetSentinel.API.Services.Interfaces;

namespace NetSentinel.API.Controllers;

[ApiController]
[Route("api/[controller]")]
public class IdsController : ControllerBase
{
    private readonly IIdsService _idsService;
    private readonly IdsSettings _settings;
    private readonly ILogger<IdsController> _logger;

    public IdsController(
        IIdsService idsService,
        IOptions<IdsSettings> settings,
        ILogger<IdsController> logger)
    {
        _idsService = idsService;
        _settings = settings.Value;
        _logger = logger;
    }

    /// <summary>
    /// Authenticated Agent ingestion. Accepts one or more normalized events.
    /// </summary>
    [HttpPost("events")]
    [RequestSizeLimit(8 * 1024 * 1024)]
    [Consumes("application/json")]
    public async Task<IActionResult> Ingest(
        [FromBody] IdsEventBatchRequest request,
        CancellationToken cancellationToken)
    {
        if (!IsAgentAuthorized(out var failure))
        {
            return failure!;
        }

        try
        {
            var result = await _idsService.IngestAsync(
                request,
                cancellationToken);

            return Ok(result);
        }
        catch (IdsValidationException ex)
        {
            return BadRequest(new { message = ex.Message });
        }
        catch (Exception ex)
        {
            _logger.LogError(
                ex,
                "Authenticated IDS event ingestion failed.");

            return StatusCode(
                StatusCodes.Status500InternalServerError,
                new
                {
                    message =
                        "IDS event ingestion failed. Review the backend log for details."
                });
        }
    }

    /// <summary>
    /// Authenticated Agent heartbeat. Also returns an operator-requested
    /// interface, which the Agent must validate before applying.
    /// </summary>
    [HttpPost("heartbeat")]
    public async Task<IActionResult> Heartbeat(
        [FromBody] IdsHeartbeatRequest request,
        CancellationToken cancellationToken)
    {
        if (!IsAgentAuthorized(out var failure))
        {
            return failure!;
        }

        try
        {
            var result = await _idsService.HeartbeatAsync(
                request,
                cancellationToken);

            return Ok(result);
        }
        catch (IdsValidationException ex)
        {
            return BadRequest(new { message = ex.Message });
        }
        catch (Exception ex)
        {
            _logger.LogError(
                ex,
                "Authenticated IDS heartbeat failed.");

            return StatusCode(
                StatusCodes.Status500InternalServerError,
                new
                {
                    message =
                        "IDS heartbeat failed. Review the backend log for details."
                });
        }
    }

    [HttpGet("status")]
    [Authorize]
    public async Task<ActionResult<IdsStatusResponse>> GetStatus(
        CancellationToken cancellationToken)
    {
        return Ok(
            await _idsService.GetStatusAsync(
                cancellationToken));
    }

    [HttpGet("sensors")]
    [Authorize]
    public async Task<ActionResult<IReadOnlyList<SensorResponse>>> GetSensors(
        CancellationToken cancellationToken)
    {
        return Ok(
            await _idsService.GetSensorsAsync(
                cancellationToken));
    }

    /// <summary>
    /// Records a desired interface for the Agent to validate and apply. The
    /// backend does not execute anything; arbitrary identifiers are rejected
    /// unless the Agent previously reported them.
    /// </summary>
    [HttpPut("sensors/{sensorId}/interface")]
    [Authorize(Roles = "Admin,SecurityAnalyst")]
    public async Task<ActionResult<SensorResponse>> SetInterface(
        string sensorId,
        [FromBody] IdsInterfaceSelectionRequest request,
        CancellationToken cancellationToken)
    {
        var userId = int.TryParse(
            User.FindFirstValue(ClaimTypes.NameIdentifier),
            out var parsedUserId)
            ? parsedUserId
            : (int?)null;

        try
        {
            var result = await _idsService.SetDesiredInterfaceAsync(
                sensorId,
                request,
                userId,
                HttpContext.Connection.RemoteIpAddress?.ToString(),
                cancellationToken);

            if (result == null)
            {
                return NotFound(new
                {
                    message = "IDS sensor not found."
                });
            }

            return Ok(result);
        }
        catch (IdsValidationException ex)
        {
            return BadRequest(new { message = ex.Message });
        }
    }

    private bool IsAgentAuthorized(out IActionResult? failure)
    {
        failure = null;

        if (string.IsNullOrWhiteSpace(_settings.ApiKey))
        {
            failure = StatusCode(
                StatusCodes.Status503ServiceUnavailable,
                new
                {
                    message =
                        "IDS ingestion is not configured on this backend. Set IdsSettings:ApiKey through user secrets or an environment variable."
                });

            return false;
        }

        if (!Request.Headers.TryGetValue(
            "X-Ids-Api-Key",
            out var providedApiKey))
        {
            failure = Unauthorized(new
            {
                message = "IDS Agent API key is missing."
            });

            return false;
        }

        var providedBytes =
            Encoding.UTF8.GetBytes(providedApiKey.ToString());

        var configuredBytes =
            Encoding.UTF8.GetBytes(_settings.ApiKey);

        if (!CryptographicOperations.FixedTimeEquals(
            providedBytes,
            configuredBytes))
        {
            failure = Unauthorized(new
            {
                message = "Invalid IDS Agent API key."
            });

            return false;
        }

        return true;
    }
}
