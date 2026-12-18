using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using NetSentinel.API.DTOs.Developer;
using NetSentinel.API.Services.Interfaces;

namespace NetSentinel.API.Controllers;

/// <summary>
/// Read-only aggregate diagnostics for the separate Developer role. The
/// DeveloperDiagnostics policy is backend-enforced; Administrator and
/// SecurityAnalyst do not satisfy it.
/// </summary>
[ApiController]
[Route("api/developer/diagnostics")]
[Authorize(Policy = "DeveloperDiagnostics")]
[EnableRateLimiting("diagnostics")]
[ResponseCache(NoStore = true, Location = ResponseCacheLocation.None)]
public sealed class DeveloperDiagnosticsController : ControllerBase
{
    private readonly IDeveloperDiagnosticsService _diagnosticsService;

    public DeveloperDiagnosticsController(
        IDeveloperDiagnosticsService diagnosticsService)
    {
        _diagnosticsService = diagnosticsService;
    }

    [HttpGet]
    [ProducesResponseType(
        typeof(DeveloperDiagnosticsResponse),
        StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType(StatusCodes.Status403Forbidden)]
    [ProducesResponseType(StatusCodes.Status429TooManyRequests)]
    public async Task<ActionResult<DeveloperDiagnosticsResponse>> Get(
        CancellationToken cancellationToken)
    {
        var diagnostics = await _diagnosticsService
            .GetAsync(cancellationToken);

        return Ok(diagnostics);
    }
}
