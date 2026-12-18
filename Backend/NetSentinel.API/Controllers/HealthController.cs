using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace NetSentinel.API.Controllers;

/// <summary>
/// Minimal anonymous liveness probe used by the mobile client's Server
/// Connection test. It exposes no configuration, database, or runtime detail.
/// </summary>
[ApiController]
[AllowAnonymous]
[Route("api/health")]
public sealed class HealthController : ControllerBase
{
    [HttpGet]
    public IActionResult Get() => Ok(new
    {
        status = "ok",
        service = "NetSentinel.API",
        utc = DateTimeOffset.UtcNow
    });
}
