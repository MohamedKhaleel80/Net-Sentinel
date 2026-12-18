using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Http.Connections;
using Microsoft.AspNetCore.SignalR.Client;
using Microsoft.Extensions.DependencyInjection;
using NetSentinel.API.DTOs.Alerts;
using NetSentinel.API.Services.Interfaces;

namespace NetSentinel.API.Tests;

public sealed class AlertHubTests : IAsyncLifetime
{
    private readonly NetSentinelApiFactory _factory = new();
    private HttpClient _client = null!;

    public async Task InitializeAsync()
    {
        await _factory.InitializeAsync();
        _client = _factory.CreateClient();
    }

    public Task DisposeAsync()
    {
        _client.Dispose();
        _factory.Dispose();
        return Task.CompletedTask;
    }

    [Fact]
    public async Task Authenticated_hub_receives_NewAlert_from_the_real_notification_service()
    {
        var registration = await _client.PostAsJsonAsync("/api/auth/register", new
        {
            displayName = "SignalR User",
            email = "signalr@example.com",
            password = "SecurePass1!",
        });
        registration.EnsureSuccessStatusCode();

        using var document = JsonDocument.Parse(
            await registration.Content.ReadAsStringAsync());
        var token = document.RootElement.GetProperty("accessToken").GetString();

        var received = new TaskCompletionSource<JsonElement>(
            TaskCreationOptions.RunContinuationsAsynchronously);

        var url = new Uri(
            $"http://localhost/hubs/alerts?access_token={Uri.EscapeDataString(token!)}");

        await using var connection = new HubConnectionBuilder()
            .WithUrl(url, options =>
            {
                options.Transports = HttpTransportType.LongPolling;
                options.HttpMessageHandlerFactory = _ => _factory.Server.CreateHandler();
            })
            .Build();

        connection.On<JsonElement>("NewAlert", alert =>
        {
            received.TrySetResult(alert);
        });

        await connection.StartAsync().WaitAsync(TimeSpan.FromSeconds(15));

        using var scope = _factory.Services.CreateScope();
        var notifier = scope.ServiceProvider
            .GetRequiredService<IAlertNotificationService>();

        await notifier.NotifyNewAlertAsync(new AlertResponse
        {
            Id = 42,
            OccurredAt = DateTimeOffset.UtcNow,
            Protocol = "TCP",
            SourceIp = "10.0.0.5",
            DestinationIp = "93.184.216.34",
            SnortRule = "1:1000001:1",
            Action = "alert",
            Message = "Test alert",
            Severity = "High",
            Status = "New",
            CreatedAt = DateTimeOffset.UtcNow,
        });

        var payload = await received.Task.WaitAsync(TimeSpan.FromSeconds(10));

        Assert.Equal(42, payload.GetProperty("id").GetInt64());
        Assert.Equal("High", payload.GetProperty("severity").GetString());
        Assert.Equal("10.0.0.5", payload.GetProperty("sourceIp").GetString());
        Assert.Equal("Test alert", payload.GetProperty("message").GetString());
    }
}
