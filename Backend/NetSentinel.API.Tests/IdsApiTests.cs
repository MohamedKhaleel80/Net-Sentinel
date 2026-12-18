using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using NetSentinel.API.Models.Identity;
using NetSentinel.API.Services;

namespace NetSentinel.API.Tests;

public sealed class IdsApiTests : IAsyncLifetime
{
    private const string ApiKey = "test-ids-api-key";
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
    public async Task Event_ingestion_requires_the_agent_key()
    {
        var missing = await _client.PostAsJsonAsync(
            "/api/ids/events",
            ValidBatch());

        Assert.Equal(HttpStatusCode.Unauthorized, missing.StatusCode);

        using var wrong = new HttpRequestMessage(
            HttpMethod.Post,
            "/api/ids/events")
        {
            Content = JsonContent.Create(ValidBatch())
        };
        wrong.Headers.Add("X-Ids-Api-Key", "wrong-key");

        var wrongResponse = await _client.SendAsync(wrong);
        Assert.Equal(HttpStatusCode.Unauthorized, wrongResponse.StatusCode);
    }

    [Fact]
    public async Task Ingestion_is_idempotent_and_populates_sensor_alert_fields()
    {
        var heartbeat = await SendHeartbeatAsync();
        heartbeat.EnsureSuccessStatusCode();

        var batch = ValidBatch();

        var first = await SendEventsAsync(batch);
        first.EnsureSuccessStatusCode();

        using var firstBody = JsonDocument.Parse(
            await first.Content.ReadAsStringAsync());
        Assert.Equal(1, firstBody.RootElement.GetProperty("accepted").GetInt32());
        Assert.Equal(1, firstBody.RootElement.GetProperty("alertsStored").GetInt32());
        Assert.Equal(0, firstBody.RootElement.GetProperty("duplicates").GetInt32());

        var second = await SendEventsAsync(batch);
        second.EnsureSuccessStatusCode();

        using var secondBody = JsonDocument.Parse(
            await second.Content.ReadAsStringAsync());
        Assert.Equal(1, secondBody.RootElement.GetProperty("accepted").GetInt32());
        Assert.Equal(0, secondBody.RootElement.GetProperty("alertsStored").GetInt32());
        Assert.Equal(1, secondBody.RootElement.GetProperty("duplicates").GetInt32());

        var token = await RegisterAndLoginAsync(
            "ids-analyst@example.com",
            "SecurePass1!");
        var status = await GetAuthorizedAsync("/api/ids/status", token);
        status.EnsureSuccessStatusCode();

        using var statusBody = JsonDocument.Parse(
            await status.Content.ReadAsStringAsync());
        var sensor = statusBody.RootElement
            .GetProperty("sensors")[0];

        Assert.Equal("lab-sensor-01", sensor.GetProperty("sensorId").GetString());
        Assert.True(sensor.GetProperty("isOnline").GetBoolean());
        Assert.Equal("Running", sensor.GetProperty("status").GetString());
        Assert.Equal("HostMonitoring", sensor.GetProperty("monitoringMode").GetString());
        Assert.Equal(1, sensor.GetProperty("alertsReceivedCount").GetInt64());

        var alerts = await GetAuthorizedAsync("/api/alerts?page=1&pageSize=10", token);
        alerts.EnsureSuccessStatusCode();

        using var alertsBody = JsonDocument.Parse(
            await alerts.Content.ReadAsStringAsync());
        var item = alertsBody.RootElement
            .GetProperty("items")[0];

        Assert.Equal("suricata", item.GetProperty("engine").GetString());
        Assert.Equal("lab-sensor-01", item.GetProperty("sensorId").GetString());
        Assert.Equal("Lab Sensor", item.GetProperty("sensorName").GetString());
        Assert.Equal("1000001", item.GetProperty("ruleId").GetString());
        Assert.Equal("Test detection", item.GetProperty("message").GetString());
        Assert.Equal("High", item.GetProperty("severity").GetString());
        Assert.Equal("HTTP", item.GetProperty("protocol").GetString());
        Assert.Equal("1:1000001:2", item.GetProperty("snortRule").GetString());
    }

    [Fact]
    public async Task Invalid_alert_identity_is_rejected_without_storing()
    {
        var batch = ValidBatch();
        batch.Events[0].SourceIp = "not-an-ip";
        batch.Events[0].Alert!.SignatureId = null;

        var response = await SendEventsAsync(batch);
        response.EnsureSuccessStatusCode();

        using var body = JsonDocument.Parse(
            await response.Content.ReadAsStringAsync());
        Assert.Equal(0, body.RootElement.GetProperty("accepted").GetInt32());
        Assert.Equal(0, body.RootElement.GetProperty("alertsStored").GetInt32());
        Assert.Equal(1, body.RootElement.GetProperty("rejected").GetArrayLength());
    }

    [Fact]
    public async Task Interface_selection_rejects_unreported_values_and_requires_manage_role()
    {
        var heartbeat = await SendHeartbeatAsync();
        heartbeat.EnsureSuccessStatusCode();

        var viewerToken = await RegisterAndLoginAsync(
            "ids-viewer@example.com",
            "SecurePass1!");

        var viewerRequest = new HttpRequestMessage(
            HttpMethod.Put,
            "/api/ids/sensors/lab-sensor-01/interface")
        {
            Content = JsonContent.Create(new
            {
                interfaceId = @"\Device\NPF_{11111111-2222-3333-4444-555555555555}"
            })
        };
        viewerRequest.Headers.Authorization =
            new AuthenticationHeaderValue("Bearer", viewerToken);

        var viewerResponse = await _client.SendAsync(viewerRequest);
        Assert.Equal(HttpStatusCode.Forbidden, viewerResponse.StatusCode);

        var adminToken = await RegisterAdminAndLoginAsync(
            "ids-admin@example.com",
            "SecurePass1!");

        var invalid = await PutAuthorizedAsync(
            "/api/ids/sensors/lab-sensor-01/interface",
            adminToken,
            new { interfaceId = @"\Device\NPF_{NOT-REPORTED}" });

        Assert.Equal(HttpStatusCode.BadRequest, invalid.StatusCode);

        var valid = await PutAuthorizedAsync(
            "/api/ids/sensors/lab-sensor-01/interface",
            adminToken,
            new
            {
                interfaceId = @"\Device\NPF_{11111111-2222-3333-4444-555555555555}"
            });

        valid.EnsureSuccessStatusCode();

        using var validBody = JsonDocument.Parse(
            await valid.Content.ReadAsStringAsync());
        Assert.Equal(
            @"\Device\NPF_{11111111-2222-3333-4444-555555555555}",
            validBody.RootElement.GetProperty("desiredInterfaceId").GetString());
    }

    [Fact]
    public void Fingerprint_is_stable_and_scoped_to_the_sensor()
    {
        var timestamp = DateTimeOffset.Parse(
            "2026-11-24T12:00:00.123456+00:00",
            CultureInfo.InvariantCulture);

        var first = IdsService.ComputeFingerprint(
            "sensor-a",
            "suricata",
            timestamp,
            "alert",
            "123",
            "1:abc",
            "10.0.0.1",
            1234,
            "10.0.0.2",
            80,
            "TCP",
            1000001,
            2);

        var second = IdsService.ComputeFingerprint(
            "sensor-a",
            "suricata",
            timestamp,
            "alert",
            "123",
            "1:abc",
            "10.0.0.1",
            1234,
            "10.0.0.2",
            80,
            "TCP",
            1000001,
            2);

        var otherSensor = IdsService.ComputeFingerprint(
            "sensor-b",
            "suricata",
            timestamp,
            "alert",
            "123",
            "1:abc",
            "10.0.0.1",
            1234,
            "10.0.0.2",
            80,
            "TCP",
            1000001,
            2);

        Assert.Equal(first, second);
        Assert.NotEqual(first, otherSensor);
        Assert.Equal(64, first.Length);
    }

    [Theory]
    [InlineData(1, "High")]
    [InlineData(2, "Medium")]
    [InlineData(3, "Low")]
    [InlineData(null, "Info")]
    [InlineData(9, "Info")]
    public void Suricata_severity_maps_to_the_existing_severity_model(
        int? suricataSeverity,
        string expected)
    {
        Assert.Equal(
            expected,
            IdsService.MapSeverity(suricataSeverity).ToString());
    }

    [Fact]
    public void Eve_timestamp_without_colon_offset_is_accepted()
    {
        Assert.True(
            IdsService.TryParseEventTimestamp(
                "2026-11-24T12:00:00.123456+0000",
                out var parsed));

        Assert.Equal(2026, parsed.Year);
        Assert.Equal(12, parsed.Hour);
        Assert.Equal(TimeSpan.Zero, parsed.Offset);
    }

    private static NetSentinel.API.DTOs.Ids.IdsEventBatchRequest ValidBatch()
    {
        var timestamp =
            DateTimeOffset.UtcNow
                .ToString("yyyy-MM-dd'T'HH:mm:ss.ffffff", CultureInfo.InvariantCulture)
            + "+0000";

        return new NetSentinel.API.DTOs.Ids.IdsEventBatchRequest
        {
            SensorId = "lab-sensor-01",
            Engine = "suricata",
            EngineVersion = "8.0.8",
            AgentVersion = "1.0.0",
            Events =
            {
                new NetSentinel.API.DTOs.Ids.IdsEventDto
                {
                    EventType = "alert",
                    Timestamp = timestamp,
                    FlowId = "123456789",
                    CommunityId = "1:abcdef",
                    SourceIp = "10.0.0.10",
                    SourcePort = 51000,
                    DestinationIp = "10.0.0.20",
                    DestinationPort = 80,
                    Protocol = "TCP",
                    ApplicationProtocol = "http",
                    Alert = new NetSentinel.API.DTOs.Ids.IdsAlertDetailDto
                    {
                        Gid = 1,
                        SignatureId = 1000001,
                        Rev = 2,
                        Signature = "Test detection",
                        Category = "Potentially Bad Traffic",
                        Severity = 1,
                        Action = "allowed"
                    },
                    RawEvent = "{\"event_type\":\"alert\"}"
                }
            }
        };
    }

    private async Task<HttpResponseMessage> SendHeartbeatAsync()
    {
        using var request = new HttpRequestMessage(
            HttpMethod.Post,
            "/api/ids/heartbeat")
        {
            Content = JsonContent.Create(new
            {
                sensorId = "lab-sensor-01",
                name = "Lab Sensor",
                hostName = "LAB-HOST",
                agentVersion = "1.0.0",
                engine = "suricata",
                engineVersion = "8.0.8",
                status = "Running",
                agentStatus = "Running",
                captureStatus = "Capturing",
                monitoringMode = "HostMonitoring",
                selectedInterfaceId = @"\Device\NPF_{11111111-2222-3333-4444-555555555555}",
                selectedInterfaceName = "Test Wi-Fi",
                selectedInterfaceDescription = "Test Wireless Adapter",
                captureInterface = @"\Device\NPF_{11111111-2222-3333-4444-555555555555}",
                pendingQueueCount = 0,
                queueCapacity = 100000,
                deliveredEventCount = 0,
                rulesetVersion = "netsentinel-1",
                interfaces = new[]
                {
                    new
                    {
                        id = @"\Device\NPF_{11111111-2222-3333-4444-555555555555}",
                        name = "Test Wi-Fi",
                        description = "Test Wireless Adapter",
                        macAddress = "AA:BB:CC:DD:EE:FF",
                        interfaceType = "Wireless80211",
                        status = "Up",
                        isUp = true,
                        supportsCapture = true,
                        ipv4Addresses = new[] { "192.168.1.20" },
                        ipv6Addresses = Array.Empty<string>()
                    }
                }
            })
        };

        request.Headers.Add("X-Ids-Api-Key", ApiKey);
        return await _client.SendAsync(request);
    }

    private async Task<HttpResponseMessage> SendEventsAsync(
        NetSentinel.API.DTOs.Ids.IdsEventBatchRequest batch)
    {
        using var request = new HttpRequestMessage(
            HttpMethod.Post,
            "/api/ids/events")
        {
            Content = JsonContent.Create(batch)
        };

        request.Headers.Add("X-Ids-Api-Key", ApiKey);
        return await _client.SendAsync(request);
    }

    private async Task<HttpResponseMessage> GetAuthorizedAsync(
        string path,
        string token)
    {
        using var request = new HttpRequestMessage(
            HttpMethod.Get,
            path);
        request.Headers.Authorization =
            new AuthenticationHeaderValue("Bearer", token);

        return await _client.SendAsync(request);
    }

    private async Task<HttpResponseMessage> PutAuthorizedAsync(
        string path,
        string token,
        object body)
    {
        using var request = new HttpRequestMessage(
            HttpMethod.Put,
            path)
        {
            Content = JsonContent.Create(body)
        };
        request.Headers.Authorization =
            new AuthenticationHeaderValue("Bearer", token);

        return await _client.SendAsync(request);
    }

    private async Task<string> RegisterAndLoginAsync(
        string email,
        string password)
    {
        var registration = await _client.PostAsJsonAsync(
            "/api/auth/register",
            new
            {
                displayName = "IDS Test User",
                email,
                password
            });

        registration.EnsureSuccessStatusCode();

        using var document = JsonDocument.Parse(
            await registration.Content.ReadAsStringAsync());

        return document.RootElement
            .GetProperty("accessToken")
            .GetString()!;
    }

    private async Task<string> RegisterAdminAndLoginAsync(
        string email,
        string password)
    {
        await RegisterAndLoginAsync(email, password);

        using (var scope = _factory.Services.CreateScope())
        {
            var users = scope.ServiceProvider
                .GetRequiredService<UserManager<ApplicationUser>>();
            var user = await users.FindByEmailAsync(email);
            Assert.NotNull(user);

            var result = await users.AddToRoleAsync(user!, "Admin");
            Assert.True(result.Succeeded);
        }

        var login = await _client.PostAsJsonAsync(
            "/api/auth/login",
            new
            {
                email,
                password
            });

        login.EnsureSuccessStatusCode();

        using var document = JsonDocument.Parse(
            await login.Content.ReadAsStringAsync());

        return document.RootElement
            .GetProperty("accessToken")
            .GetString()!;
    }
}
