using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using NetSentinel.API.DTOs.Snort;
using NetSentinel.API.Models.Settings;
using NetSentinel.API.Services.Interfaces;

namespace NetSentinel.API.Controllers;

[ApiController]
[Route("api/[controller]")]
public class SnortController : ControllerBase
{
    private readonly ISnortService _snortService;
    private readonly ISnortIngestionMonitor _monitor;
    private readonly SnortSettings _snortSettings;
    private readonly ILogger<SnortController> _logger;

    public SnortController(
        ISnortService snortService,
        ISnortIngestionMonitor monitor,
        IOptions<SnortSettings> snortOptions,
        ILogger<SnortController> logger)
    {
        _snortService = snortService;
        _monitor = monitor;
        _snortSettings = snortOptions.Value;
        _logger = logger;
    }

    [HttpGet("health")]
    [Authorize]
    public ActionResult<SnortHealthResponse> GetHealth()
    {
        var snapshot = _monitor.GetSnapshot();
        var logFileConfigured =
            !string.IsNullOrWhiteSpace(_snortSettings.AlertFilePath);
        var healthy =
            snapshot.Enabled &&
            snapshot.WatcherActive &&
            snapshot.LogFileExists &&
            snapshot.State is "Starting" or "WatchingLogFile";

        var message = snapshot.State switch
        {
            "Disabled" =>
                "Snort log ingestion is disabled by configuration. No new file events will be ingested.",
            "WaitingForLogFile" =>
                "The watcher is active, but the configured Snort JSON log file was not found on the last poll.",
            "Error" =>
                "The Snort ingestion watcher reported an error. Review lastError and the backend logs.",
            "Stopped" =>
                "The Snort ingestion watcher is stopped.",
            "Starting" =>
                "The Snort ingestion watcher is starting and has not completed a poll yet.",
            _ when snapshot.LastAlertAtUtc.HasValue =>
                "The Snort log watcher is active and the log file is accessible. At least one alert has been ingested.",
            _ =>
                "The Snort log watcher is active and the log file is accessible. No alert has been ingested yet."
        };

        return Ok(new SnortHealthResponse
        {
            Enabled = snapshot.Enabled,
            WatcherActive = snapshot.WatcherActive,
            IngestionState = snapshot.State,
            LogFileConfigured = logFileConfigured,
            LogFileName = logFileConfigured
                ? Path.GetFileName(_snortSettings.AlertFilePath)
                : null,
            LogFileExists = snapshot.LogFileExists,
            StartedAtUtc = snapshot.StartedAtUtc,
            LastPollAtUtc = snapshot.LastPollAtUtc,
            LastAlertAtUtc = snapshot.LastAlertAtUtc,
            LastProcessedAlertId = snapshot.LastProcessedAlertId,
            ProcessedAlertsThisRun = snapshot.ProcessedAlertsThisRun,
            LastError = snapshot.LastError,
            LastErrorAtUtc = snapshot.LastErrorAtUtc,
            EngineState = "NotMonitored",
            EngineStateVerified = false,
            Healthy = healthy,
            Message = message,
            CheckedAtUtc = DateTimeOffset.UtcNow
        });
    }

    [HttpPost("alert")]
    public async Task<IActionResult> ReceiveAlert(
        [FromBody] SnortAlertDto request)
    {
        if (string.IsNullOrWhiteSpace(
            _snortSettings.ApiKey))
        {
            return StatusCode(
                StatusCodes.Status500InternalServerError,
                new
                {
                    message =
                        "Snort API key is not configured."
                });
        }

        if (!Request.Headers.TryGetValue(
            "X-Snort-Api-Key",
            out var providedApiKey))
        {
            return Unauthorized(new
            {
                message =
                    "Snort API key is missing."
            });
        }

        var providedKeyBytes =
            Encoding.UTF8.GetBytes(providedApiKey.ToString());

        var configuredKeyBytes =
            Encoding.UTF8.GetBytes(_snortSettings.ApiKey);

        if (!CryptographicOperations.FixedTimeEquals(
            providedKeyBytes,
            configuredKeyBytes))
        {
            return Unauthorized(new
            {
                message =
                    "Invalid Snort API key."
            });
        }

        try
        {
            var alertId =
                await _snortService.ProcessAlertAsync(
                    request);

            _monitor.MarkAlertProcessed(alertId);

            return Ok(new
            {
                message =
                    "Snort alert processed successfully.",

                alertId
            });
        }
        catch (Exception ex)
        {
            _logger.LogError(
                ex,
                "Failed to process an authenticated Snort alert.");

            return StatusCode(
                StatusCodes.Status500InternalServerError,
                new
            {
                message = "Snort alert processing failed."
            });
        }
    }
}