using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using NetSentinel.API.DTOs.Assistant;
using NetSentinel.API.Services.Assistant;

namespace NetSentinel.API.Controllers;

[ApiController]
[Route("api/[controller]")]
[Authorize]
public class AssistantController : ControllerBase
{
    private readonly IAssistantService _assistant;

    public AssistantController(IAssistantService assistant)
    {
        _assistant = assistant;
    }

    [HttpGet("capabilities")]
    public ActionResult<AssistantCapabilitiesResponse> GetCapabilities()
    {
        return Ok(_assistant.GetCapabilities());
    }

    [HttpPost("chat")]
    public async Task<ActionResult<AssistantChatResponse>> Chat(
        [FromBody] AssistantChatRequest? request,
        CancellationToken cancellationToken)
    {
        if (request == null)
        {
            return BadRequest(new { message = "A chat request is required." });
        }

        try
        {
            return Ok(
                await _assistant.AskAsync(
                    request,
                    GetUserId(),
                    cancellationToken));
        }
        catch (AssistantValidationException exception)
        {
            return BadRequest(new { message = exception.Message });
        }
        catch (AssistantNotConfiguredException exception)
        {
            return StatusCode(
                StatusCodes.Status503ServiceUnavailable,
                new { message = exception.Message });
        }
        catch (AssistantProviderException exception)
        {
            return StatusCode(
                StatusCodes.Status502BadGateway,
                new { message = exception.Message });
        }
    }

    private int? GetUserId() =>
        int.TryParse(
            User.FindFirstValue(ClaimTypes.NameIdentifier),
            out var userId)
            ? userId
            : null;
}
