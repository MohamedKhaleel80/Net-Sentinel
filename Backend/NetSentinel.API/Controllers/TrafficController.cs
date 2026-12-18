using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using NetSentinel.Ntopng.Models.Traffic;
using NetSentinel.Ntopng.Options;
using NetSentinel.Ntopng.Services;

namespace NetSentinel.Ntopng.Controllers;

/// <summary>Error body returned for every failure. Swap for the host app's shared wrapper if it has one.</summary>
public sealed record TrafficErrorResponse(string Code, string Message);

[ApiController]
[Route("api/traffic")]
// INTEGRATION: replace with the existing policy/role, e.g. [Authorize(Policy = "AdminOnly")] or [Authorize(Roles = "Admin")].
[Authorize]
public sealed class TrafficController : ControllerBase
{
    private readonly INtopngClient _client;
    private readonly NtopngOptions _options;
    private readonly ILogger<TrafficController> _log;

    public TrafficController(INtopngClient client, IOptions<NtopngOptions> options, ILogger<TrafficController> log)
    {
        _client = client; _options = options.Value; _log = log;
    }

    [HttpGet("summary")]
    public Task<IActionResult> GetSummary(CancellationToken ct) =>
        Run(async () => Ok(await _client.GetTrafficSummaryAsync(ct)));

    [HttpGet("hosts")]
    public Task<IActionResult> GetHosts([FromQuery] int page = 1, [FromQuery] int? pageSize = null, CancellationToken ct = default) =>
        Paged(page, pageSize, async size => Ok(await _client.GetActiveHostsAsync(page, size, ct)));

    [HttpGet("flows")]
    public Task<IActionResult> GetFlows([FromQuery] int page = 1, [FromQuery] int? pageSize = null, CancellationToken ct = default) =>
        Paged(page, pageSize, async size => Ok(await _client.GetActiveFlowsAsync(page, size, ct)));

    [HttpGet("protocols")]
    public Task<IActionResult> GetProtocols(CancellationToken ct) =>
        Run(async () => Ok(await _client.GetProtocolStatsAsync(ct)));

    [HttpGet("health")]
    public async Task<IActionResult> GetHealth(CancellationToken ct)
    {
        var h = await _client.CheckHealthAsync(ct);
        var healthy = h.Reachable &&
                      h.Authenticated &&
                      string.Equals(h.Status, "ok", StringComparison.OrdinalIgnoreCase);

        return healthy
            ? Ok(h)
            : StatusCode(StatusCodes.Status503ServiceUnavailable, h);
    }

    private Task<IActionResult> Paged(int page, int? pageSize, Func<int, Task<IActionResult>> action)
    {
        var size = pageSize ?? _options.DefaultPageSize;
        if (page < 1)
            return Task.FromResult<IActionResult>(BadRequest(new TrafficErrorResponse("invalid_pagination", "page must be >= 1.")));
        if (size < 1 || size > _options.MaxPageSize)
            return Task.FromResult<IActionResult>(BadRequest(new TrafficErrorResponse("invalid_pagination", $"pageSize must be between 1 and {_options.MaxPageSize}.")));
        return Run(() => action(size));
    }

    private async Task<IActionResult> Run(Func<Task<IActionResult>> action)
    {
        try { return await action(); }
        catch (OperationCanceledException) { return StatusCode(StatusCodes.Status499ClientClosedRequest); }
        catch (NtopngException ex)
        {
            _log.LogWarning("ntopng call failed: {Kind}", ex.Kind);
            var (status, code) = ex.Kind switch
            {
                NtopngErrorKind.Timeout => (StatusCodes.Status504GatewayTimeout, "ntopng_timeout"),
                NtopngErrorKind.Unreachable => (StatusCodes.Status503ServiceUnavailable, "ntopng_unreachable"),
                // 502 (not 401) so clients don't mistake an ntopng credential problem for an expired JWT.
                NtopngErrorKind.AuthenticationFailed => (StatusCodes.Status502BadGateway, "ntopng_auth_failed"),
                _ => (StatusCodes.Status502BadGateway, "ntopng_bad_response")
            };
            return StatusCode(status, new TrafficErrorResponse(code, ex.Message));
        }
    }
}
