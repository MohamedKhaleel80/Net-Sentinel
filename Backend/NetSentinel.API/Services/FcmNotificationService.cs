using FirebaseAdmin;
using FirebaseAdmin.Messaging;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using NetSentinel.API.Data;
using NetSentinel.API.DTOs.Alerts;
using NetSentinel.API.Models.Settings;
using NetSentinel.API.Services.Interfaces;

namespace NetSentinel.API.Services;

public class FcmNotificationService
    : IFcmNotificationService
{
    private readonly NetSentinelDbContext _dbContext;
    private readonly FirebaseSettings _settings;
    private readonly ILogger<FcmNotificationService> _logger;

    public FcmNotificationService(
        NetSentinelDbContext dbContext,
        IOptions<FirebaseSettings> options,
        ILogger<FcmNotificationService> logger)
    {
        _dbContext = dbContext;
        _settings = options.Value;
        _logger = logger;
    }

    public async Task SendAlertNotificationAsync(
        AlertResponse alert)
    {
        if (!_settings.Enabled)
        {
            return;
        }

        if (FirebaseApp.DefaultInstance == null)
        {
            _logger.LogError(
                "Firebase notifications are enabled but the Firebase app is not initialized; skipping push delivery.");
            return;
        }

        var tokens =
            await _dbContext.FcmTokens
                .Where(x => x.IsActive)
                .Select(x => x.Token)
                .ToListAsync();

        if (tokens.Count == 0)
        {
            return;
        }

        foreach (var token in tokens)
        {
            try
            {
                var message = new Message
                {
                    Token = token,

                    Notification = new Notification
                    {
                        Title = $"NetSentinel Alert: {alert.Severity}",
                        Body =
                            $"{alert.Protocol} alert from " +
                            $"{alert.SourceIp}"
                    },

                    Data = new Dictionary<string, string>
                    {
                        ["alertId"] =
                            alert.Id.ToString(),

                        ["severity"] =
                            alert.Severity,

                        ["sourceIp"] =
                            alert.SourceIp,

                        ["destinationIp"] =
                            alert.DestinationIp,

                        ["protocol"] =
                            alert.Protocol
                    }
                };

                await FirebaseMessaging.DefaultInstance
                    .SendAsync(message);
            }
            catch (FirebaseMessagingException ex)
            {
                _logger.LogWarning(
                    ex,
                    "Firebase rejected FCM token {TokenId}; deactivating it.",
                    token.Length > 8 ? token[..8] : "redacted");

                await _dbContext.FcmTokens
                    .Where(x => x.Token == token)
                    .ExecuteUpdateAsync(
                        setters => setters.SetProperty(
                            x => x.IsActive,
                            false));
            }
            catch (Exception ex)
            {
                // Push delivery must never break alert persistence or SignalR.
                _logger.LogError(
                    ex,
                    "Push notification delivery failed; the in-app alert was still delivered.");
            }
        }
    }
}