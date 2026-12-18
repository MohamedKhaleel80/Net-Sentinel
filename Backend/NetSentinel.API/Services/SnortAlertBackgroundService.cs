using System.Text.Json;
using NetSentinel.API.DTOs.Snort;
using NetSentinel.API.Models.Settings;
using NetSentinel.API.Services.Interfaces;
using Microsoft.Extensions.Options;

namespace NetSentinel.API.Services;

public class SnortAlertBackgroundService
    : BackgroundService
{
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly ISnortIngestionMonitor _monitor;
    private readonly ILogger<SnortAlertBackgroundService> _logger;
    private readonly SnortSettings _settings;

    private long _position;

    public SnortAlertBackgroundService(
        IServiceScopeFactory scopeFactory,
        ISnortIngestionMonitor monitor,
        ILogger<SnortAlertBackgroundService> logger,
        IOptions<SnortSettings> options)
    {
        _scopeFactory = scopeFactory;
        _monitor = monitor;
        _logger = logger;
        _settings = options.Value;
    }

    protected override async Task ExecuteAsync(
        CancellationToken stoppingToken)
    {
        if (!_settings.Enabled)
        {
            _monitor.MarkDisabled();
            _logger.LogInformation(
                "Snort background service is disabled.");

            return;
        }

        _monitor.MarkStarted();

        _logger.LogInformation(
            "Snort local file watcher started for {AlertFilePath} with a {PollIntervalMilliseconds} ms poll interval.",
            Path.GetFullPath(_settings.AlertFilePath),
            _settings.PollIntervalMilliseconds);

        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                try
                {
                    var alertFilePath =
                        Path.GetFullPath(_settings.AlertFilePath);

                    var exists = File.Exists(alertFilePath);
                    _monitor.MarkPoll(exists);

                    if (exists)
                    {
                        await ProcessFileAsync(
                            alertFilePath,
                            stoppingToken);
                    }
                }
                catch (OperationCanceledException)
                    when (stoppingToken.IsCancellationRequested)
                {
                    // Normal shutdown while reading a line or waiting for I/O.
                    break;
                }
                catch (Exception ex)
                {
                    _monitor.MarkError(ex.Message);

                    _logger.LogError(
                        ex,
                        "Error while processing Snort alert file.");
                }

                try
                {
                    await Task.Delay(
                        _settings.PollIntervalMilliseconds,
                        stoppingToken);
                }
                catch (OperationCanceledException)
                    when (stoppingToken.IsCancellationRequested)
                {
                    // Normal shutdown while sleeping between polls.
                    break;
                }
            }
        }
        finally
        {
            _monitor.MarkStopped();
        }
    }

    private async Task ProcessFileAsync(
        string alertFilePath,
        CancellationToken cancellationToken)
    {
        var fileInfo =
            new FileInfo(alertFilePath);

        if (fileInfo.Length < _position)
        {
            _position = 0;
        }

        if (fileInfo.Length == _position)
        {
            return;
        }

        using var stream =
            new FileStream(
                alertFilePath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite);

        stream.Seek(
            _position,
            SeekOrigin.Begin);

        using var reader = new StreamReader(stream);
        string? line;
        while ((line = await reader.ReadLineAsync(cancellationToken)) != null)
        {
            if (string.IsNullOrWhiteSpace(line))
            {
                continue;
            }

            await ProcessLineAsync(
                line);
        }

        _position = stream.Position;
    }

    private async Task ProcessLineAsync(
        string line)
    {
        try
        {
            var alert =
                JsonSerializer.Deserialize<SnortAlertDto>(
                    line,
                    new JsonSerializerOptions
                    {
                        PropertyNameCaseInsensitive = true
                    });

            if (alert == null)
            {
                return;
            }

            using var scope =
                _scopeFactory.CreateScope();

            var snortService =
                scope.ServiceProvider
                    .GetRequiredService<ISnortService>();

            var alertId = await snortService.ProcessAlertAsync(
                alert);

            _monitor.MarkAlertProcessed(alertId);
        }
        catch (JsonException ex)
        {
            _monitor.MarkError(
                "A malformed Snort JSON line was ignored.");

            _logger.LogWarning(
                ex,
                "Invalid Snort JSON line ignored.");
        }
    }
}
