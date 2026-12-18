using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using NetSentinel.API.Models.Settings;

namespace NetSentinel.API.Controllers;

/// <summary>
/// Shared constant-time Agent API-key validation for Agent-only endpoints.
/// User JWT authentication never authorizes these routes.
/// </summary>
public abstract class AgentEndpointController : ControllerBase
{
    protected ObjectResult? RejectUnauthorizedAgent(IdsSettings settings)
    {
        if (string.IsNullOrWhiteSpace(settings.ApiKey))
        {
            return StatusCode(
                StatusCodes.Status503ServiceUnavailable,
                new
                {
                    message =
                        "Agent endpoints are not configured on this backend. Set IdsSettings:ApiKey through user secrets or an environment variable."
                });
        }

        if (!Request.Headers.TryGetValue(
            "X-Ids-Api-Key",
            out var providedApiKey))
        {
            return Unauthorized(new
            {
                message = "Agent API key is missing."
            });
        }

        var providedBytes =
            Encoding.UTF8.GetBytes(providedApiKey.ToString());

        var configuredBytes =
            Encoding.UTF8.GetBytes(settings.ApiKey);

        if (!CryptographicOperations.FixedTimeEquals(
            providedBytes,
            configuredBytes))
        {
            return Unauthorized(new
            {
                message = "Invalid Agent API key."
            });
        }

        return null;
    }
}
