using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using NetSentinel.API.Models.Identity;

namespace NetSentinel.API.Tests;

public sealed class CaptureAnalysisApiTests : IAsyncLifetime
{
    private const string AgentKey = "test-ids-api-key";
    private const string SensorId = "capture-sensor-01";
    private const string InterfaceId =
        @"\Device\NPF_{CAPTURE-0001}";

    private static readonly byte[] MinimalPcap =
    {
        0xD4, 0xC3, 0xB2, 0xA1, 0x02, 0x00, 0x04, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xFF, 0xFF, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00
    };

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
    public async Task Agent_endpoints_reject_missing_and_wrong_keys()
    {
        using var missing = await _client.PostAsJsonAsync(
            "/api/agent/captures/claim",
            new { sensorId = SensorId });

        Assert.Equal(HttpStatusCode.Unauthorized, missing.StatusCode);

        using var wrong = new HttpRequestMessage(
            HttpMethod.Post,
            "/api/agent/captures/claim")
        {
            Content = JsonContent.Create(new { sensorId = SensorId })
        };
        wrong.Headers.Add("X-Ids-Api-Key", "wrong-agent-key");

        var wrongResponse = await _client.SendAsync(wrong);
        Assert.Equal(HttpStatusCode.Unauthorized, wrongResponse.StatusCode);

        using var analysisClaim = await _client.PostAsJsonAsync(
            "/api/agent/analysis/claim",
            new { sensorId = SensorId });

        Assert.Equal(HttpStatusCode.Unauthorized, analysisClaim.StatusCode);
    }

    [Fact]
    public async Task Capture_requires_an_online_agent()
    {
        var adminToken = await RegisterAdminAsync(
            "capture-no-agent@example.com");

        var response = await SendAuthorizedAsync(
            HttpMethod.Post,
            "/api/capture/jobs",
            adminToken,
            new
            {
                interfaceId = InterfaceId,
                durationSeconds = 30,
                maxBytes = 1024 * 1024
            });

        Assert.Equal(
            HttpStatusCode.ServiceUnavailable,
            response.StatusCode);
    }

    [Fact]
    public async Task Capture_and_offline_analysis_round_trip_stays_out_of_live_alerts()
    {
        var adminToken = await RegisterAdminAsync(
            "capture-admin@example.com");
        var viewerToken = await RegisterViewerAsync(
            "capture-viewer@example.com");

        var heartbeat = await SendHeartbeatAsync();
        heartbeat.EnsureSuccessStatusCode();

        var interfaces = await GetAuthorizedAsync(
            "/api/capture/interfaces",
            adminToken);
        interfaces.EnsureSuccessStatusCode();

        using (var document = JsonDocument.Parse(
            await interfaces.Content.ReadAsStringAsync()))
        {
            var root = document.RootElement;
            Assert.True(root.GetProperty("agentAvailable").GetBoolean());
            Assert.Equal(SensorId, root.GetProperty("sensorId").GetString());
            Assert.Equal(
                InterfaceId,
                root.GetProperty("interfaces")[0]
                    .GetProperty("id")
                    .GetString());
        }

        // A Viewer may observe but not start a capture.
        var forbidden = await SendAuthorizedAsync(
            HttpMethod.Post,
            "/api/capture/jobs",
            viewerToken,
            new
            {
                interfaceId = InterfaceId,
                durationSeconds = 30,
                maxBytes = 1024 * 1024
            });

        Assert.Equal(HttpStatusCode.Forbidden, forbidden.StatusCode);

        var create = await SendAuthorizedAsync(
            HttpMethod.Post,
            "/api/capture/jobs",
            adminToken,
            new
            {
                interfaceId = InterfaceId,
                durationSeconds = 30,
                maxBytes = 1024 * 1024,
                filter = "udp port 53"
            });

        create.EnsureSuccessStatusCode();

        Guid jobId;

        using (var document = JsonDocument.Parse(
            await create.Content.ReadAsStringAsync()))
        {
            var root = document.RootElement;
            jobId = root.GetProperty("id").GetGuid();
            Assert.Equal("Pending", root.GetProperty("status").GetString());
            Assert.Equal(
                "udp port 53",
                root.GetProperty("filter").GetString());
        }

        var claim = await SendAgentAsync(
            HttpMethod.Post,
            "/api/agent/captures/claim",
            new { sensorId = SensorId });

        claim.EnsureSuccessStatusCode();

        using (var document = JsonDocument.Parse(
            await claim.Content.ReadAsStringAsync()))
        {
            var root = document.RootElement;
            Assert.Equal(jobId, root.GetProperty("id").GetGuid());
            Assert.Equal(
                InterfaceId,
                root.GetProperty("interfaceId").GetString());
            Assert.Equal("udp port 53", root.GetProperty("filter").GetString());
        }

        var running = await GetAuthorizedAsync(
            $"/api/capture/jobs/{jobId:D}",
            adminToken);
        running.EnsureSuccessStatusCode();

        using (var document = JsonDocument.Parse(
            await running.Content.ReadAsStringAsync()))
        {
            Assert.Equal(
                "Running",
                document.RootElement.GetProperty("status").GetString());
        }

        var progress = await SendAgentAsync(
            HttpMethod.Post,
            $"/api/agent/captures/{jobId:D}/progress",
            new
            {
                sensorId = SensorId,
                status = "Running",
                bytesWritten = 4096
            });

        progress.EnsureSuccessStatusCode();

        using (var document = JsonDocument.Parse(
            await progress.Content.ReadAsStringAsync()))
        {
            Assert.False(
                document.RootElement.GetProperty("stopRequested").GetBoolean());
        }

        // A second active capture on the same sensor is rejected.
        var concurrent = await SendAuthorizedAsync(
            HttpMethod.Post,
            "/api/capture/jobs",
            adminToken,
            new
            {
                interfaceId = InterfaceId,
                durationSeconds = 30,
                maxBytes = 1024 * 1024
            });

        Assert.Equal(HttpStatusCode.Conflict, concurrent.StatusCode);

        var stop = await SendAuthorizedAsync(
            HttpMethod.Post,
            $"/api/capture/jobs/{jobId:D}/stop",
            adminToken,
            new { });

        stop.EnsureSuccessStatusCode();

        var afterStop = await SendAgentAsync(
            HttpMethod.Post,
            $"/api/agent/captures/{jobId:D}/progress",
            new
            {
                sensorId = SensorId,
                status = "Running",
                bytesWritten = 8192
            });

        afterStop.EnsureSuccessStatusCode();

        using (var document = JsonDocument.Parse(
            await afterStop.Content.ReadAsStringAsync()))
        {
            Assert.True(
                document.RootElement.GetProperty("stopRequested").GetBoolean());
        }

        var sha256 = Convert.ToHexString(
            SHA256.HashData(MinimalPcap)).ToLowerInvariant();

        var upload = await UploadCaptureAsync(
            jobId,
            MinimalPcap,
            sha256);

        upload.EnsureSuccessStatusCode();

        Guid artifactId;

        using (var document = JsonDocument.Parse(
            await upload.Content.ReadAsStringAsync()))
        {
            var root = document.RootElement;
            Assert.Equal(
                "Completed",
                root.GetProperty("status").GetString());
            artifactId = root.GetProperty("artifactId").GetGuid();
            Assert.NotEqual(Guid.Empty, artifactId);
        }

        var artifacts = await GetAuthorizedAsync(
            "/api/artifacts",
            adminToken);
        artifacts.EnsureSuccessStatusCode();

        using (var document = JsonDocument.Parse(
            await artifacts.Content.ReadAsStringAsync()))
        {
            var root = document.RootElement;
            Assert.Equal(1, root.GetArrayLength());
            Assert.Equal(
                artifactId,
                root[0].GetProperty("id").GetGuid());
            Assert.Equal("Capture", root[0].GetProperty("kind").GetString());
            Assert.Equal(
                sha256,
                root[0].GetProperty("sha256").GetString());
        }

        // The other account cannot read the capture or its later analysis.
        var otherArtifact = await GetAuthorizedAsync(
            $"/api/artifacts/{artifactId:D}",
            viewerToken);
        Assert.Equal(HttpStatusCode.NotFound, otherArtifact.StatusCode);

        var analysisCreate = await SendAuthorizedAsync(
            HttpMethod.Post,
            "/api/analysis/jobs",
            adminToken,
            new { artifactId });

        analysisCreate.EnsureSuccessStatusCode();

        Guid analysisJobId;

        using (var document = JsonDocument.Parse(
            await analysisCreate.Content.ReadAsStringAsync()))
        {
            analysisJobId =
                document.RootElement.GetProperty("id").GetGuid();
            Assert.Equal(
                "Queued",
                document.RootElement.GetProperty("status").GetString());
        }

        var analysisClaim = await SendAgentAsync(
            HttpMethod.Post,
            "/api/agent/analysis/claim",
            new { sensorId = SensorId });

        analysisClaim.EnsureSuccessStatusCode();

        using (var document = JsonDocument.Parse(
            await analysisClaim.Content.ReadAsStringAsync()))
        {
            var root = document.RootElement;
            Assert.Equal(
                analysisJobId,
                root.GetProperty("id").GetGuid());
            Assert.Equal(
                sha256,
                root.GetProperty("sha256").GetString());
        }

        var source = await SendAgentAsync(
            HttpMethod.Get,
            $"/api/agent/analysis/{analysisJobId:D}/source?sensorId={Uri.EscapeDataString(SensorId)}",
            null);

        source.EnsureSuccessStatusCode();
        Assert.Equal(
            MinimalPcap,
            await source.Content.ReadAsByteArrayAsync());

        var complete = await SendAgentAsync(
            HttpMethod.Post,
            $"/api/agent/analysis/{analysisJobId:D}/complete",
            new
            {
                sensorId = SensorId,
                engine = "suricata",
                engineVersion = "8.0.8",
                result = new
                {
                    analysisVersion = 1,
                    engine = "suricata",
                    engineVersion = "8.0.8",
                    sourceFile = new
                    {
                        name = "capture-test.pcap",
                        sizeBytes = MinimalPcap.Length,
                        sha256
                    },
                    capture = new
                    {
                        firstEventAtUtc = "2026-12-10T02:00:00Z",
                        lastEventAtUtc = "2026-12-10T02:00:05Z",
                        durationSeconds = 5.0,
                        packetsAnalyzed = 2,
                        bytesAnalyzed = 193
                    },
                    summary = new
                    {
                        flowCount = 2,
                        dnsCount = 1,
                        httpCount = 0,
                        tlsCount = 0,
                        alertCount = 1,
                        uniqueSourceIpCount = 1,
                        uniqueDestinationIpCount = 1
                    },
                    findings = new[]
                    {
                        new
                        {
                            signature =
                                "NetSentinel validation DNS query",
                            signatureId = 9000002,
                            severity = 1,
                            category = "NetSentinel",
                            action = "allowed",
                            protocol = "UDP",
                            sourceIp = "10.0.0.10",
                            sourcePort = 12345,
                            destinationIp = "10.0.0.20",
                            destinationPort = 53,
                            timestamp = "2026-12-10T02:00:03Z"
                        }
                    },
                    topTalkers = new[]
                    {
                        new
                        {
                            ip = "10.0.0.10",
                            bytes = 84,
                            packets = 1,
                            direction = "source"
                        }
                    },
                    dnsQueries = new[]
                    {
                        new { name = "netsentinel-test.invalid", count = 1 }
                    },
                    httpHosts = Array.Empty<object>(),
                    tlsServerNames = Array.Empty<object>(),
                    notes = Array.Empty<string>(),
                    rawEveLine = "{\"event_type\":\"alert\",\"payload\":\"secret\"}"
                }
            });

        complete.EnsureSuccessStatusCode();

        var detail = await GetAuthorizedAsync(
            $"/api/analysis/jobs/{analysisJobId:D}",
            adminToken);
        detail.EnsureSuccessStatusCode();

        using (var document = JsonDocument.Parse(
            await detail.Content.ReadAsStringAsync()))
        {
            var root = document.RootElement;
            Assert.Equal("Completed", root.GetProperty("status").GetString());
            Assert.Equal("suricata", root.GetProperty("engine").GetString());
            Assert.Equal(1, root.GetProperty("alertCount").GetInt32());
            Assert.Equal(1, root.GetProperty("highCount").GetInt32());
            Assert.Equal(0, root.GetProperty("mediumCount").GetInt32());

            var result = root.GetProperty("result");
            Assert.False(result.TryGetProperty("rawEveLine", out _));
            Assert.Equal(
                "NetSentinel validation DNS query",
                result.GetProperty("findings")[0]
                    .GetProperty("signature")
                    .GetString());
            Assert.Equal(
                "10.0.0.10",
                result.GetProperty("findings")[0]
                    .GetProperty("sourceIp")
                    .GetString());
        }

        var otherAnalysis = await GetAuthorizedAsync(
            $"/api/analysis/jobs/{analysisJobId:D}",
            viewerToken);
        Assert.Equal(HttpStatusCode.NotFound, otherAnalysis.StatusCode);

        // Offline findings must not be inserted into the live alert pipeline.
        var alerts = await GetAuthorizedAsync(
            "/api/alerts?page=1&pageSize=10",
            adminToken);
        alerts.EnsureSuccessStatusCode();

        using (var document = JsonDocument.Parse(
            await alerts.Content.ReadAsStringAsync()))
        {
            Assert.Equal(
                0,
                document.RootElement.GetProperty("items").GetArrayLength());
        }

        var artifactDetail = await GetAuthorizedAsync(
            $"/api/artifacts/{artifactId:D}",
            adminToken);
        artifactDetail.EnsureSuccessStatusCode();

        using (var document = JsonDocument.Parse(
            await artifactDetail.Content.ReadAsStringAsync()))
        {
            var root = document.RootElement;
            Assert.Equal(
                "Completed",
                root.GetProperty("analysisStatus").GetString());
            Assert.Equal(1, root.GetProperty("alertCount").GetInt32());
        }
    }

    [Fact]
    public async Task Upload_rejects_non_capture_and_mismatched_extensions()
    {
        var adminToken = await RegisterAdminAsync(
            "capture-upload@example.com");

        var fake = await UploadFileAsync(
            adminToken,
            "not-a-capture.pcap",
            System.Text.Encoding.UTF8.GetBytes("not a pcap file"));

        Assert.Equal(HttpStatusCode.BadRequest, fake.StatusCode);

        var wrongExtension = await UploadFileAsync(
            adminToken,
            "capture.exe",
            MinimalPcap);

        Assert.Equal(HttpStatusCode.BadRequest, wrongExtension.StatusCode);
    }

    private async Task<HttpResponseMessage> UploadCaptureAsync(
        Guid jobId,
        byte[] content,
        string sha256)
    {
        using var form = new MultipartFormDataContent();
        form.Add(new StringContent(SensorId), "sensorId");
        form.Add(new StringContent(sha256), "sha256");

        var file = new ByteArrayContent(content);
        file.Headers.ContentType =
            new MediaTypeHeaderValue("application/vnd.tcpdump.pcap");
        form.Add(file, "file", "capture-test.pcap");

        return await SendAgentAsync(
            HttpMethod.Post,
            $"/api/agent/captures/{jobId:D}/artifact",
            form);
    }

    private async Task<HttpResponseMessage> UploadFileAsync(
        string token,
        string fileName,
        byte[] content)
    {
        using var form = new MultipartFormDataContent();
        var file = new ByteArrayContent(content);
        form.Add(file, "file", fileName);

        return await SendAuthorizedAsync(
            HttpMethod.Post,
            "/api/artifacts",
            token,
            form);
    }

    private async Task<HttpResponseMessage> SendHeartbeatAsync()
    {
        return await SendAgentAsync(
            HttpMethod.Post,
            "/api/ids/heartbeat",
            new
            {
                sensorId = SensorId,
                name = "Capture Test Sensor",
                hostName = "CAPTURE-HOST",
                agentVersion = "1.0.0",
                engine = "suricata",
                engineVersion = "8.0.8",
                status = "Running",
                agentStatus = "Running",
                captureStatus = "Stopped",
                monitoringMode = "HostMonitoring",
                selectedInterfaceId = InterfaceId,
                selectedInterfaceName = "Test Adapter",
                captureInterface = InterfaceId,
                pendingQueueCount = 0,
                queueCapacity = 100000,
                deliveredEventCount = 0,
                rulesetVersion = "netsentinel-1",
                interfaces = new[]
                {
                    new
                    {
                        id = InterfaceId,
                        name = "Test Adapter",
                        description = "Test capture adapter",
                        macAddress = "AA:BB:CC:DD:EE:FF",
                        interfaceType = "Ethernet",
                        status = "Up",
                        isUp = true,
                        supportsCapture = true,
                        ipv4Addresses = new[] { "10.0.0.10" },
                        ipv6Addresses = Array.Empty<string>()
                    }
                }
            });
    }

    private Task<HttpResponseMessage> SendAgentAsync(
        HttpMethod method,
        string path,
        object? body)
    {
        var request = new HttpRequestMessage(method, path);

        if (body != null)
        {
            request.Content = body is HttpContent content
                ? content
                : JsonContent.Create(body);
        }

        request.Headers.Add("X-Ids-Api-Key", AgentKey);
        return _client.SendAsync(request);
    }

    private Task<HttpResponseMessage> SendAuthorizedAsync(
        HttpMethod method,
        string path,
        string token,
        object? body)
    {
        var request = new HttpRequestMessage(method, path);

        if (body != null)
        {
            request.Content = body is HttpContent content
                ? content
                : JsonContent.Create(body);
        }

        request.Headers.Authorization =
            new AuthenticationHeaderValue("Bearer", token);

        return _client.SendAsync(request);
    }

    private Task<HttpResponseMessage> GetAuthorizedAsync(
        string path,
        string token) =>
        SendAuthorizedAsync(HttpMethod.Get, path, token, null);

    private async Task<string> RegisterViewerAsync(string email)
    {
        var registration = await _client.PostAsJsonAsync(
            "/api/auth/register",
            new
            {
                displayName = "Capture Viewer",
                email,
                password = "SecurePass1!"
            });

        registration.EnsureSuccessStatusCode();

        using var document = JsonDocument.Parse(
            await registration.Content.ReadAsStringAsync());

        return document.RootElement
            .GetProperty("accessToken")
            .GetString()!;
    }

    private async Task<string> RegisterAdminAsync(string email)
    {
        await RegisterViewerAsync(email);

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
                password = "SecurePass1!"
            });

        login.EnsureSuccessStatusCode();

        using var document = JsonDocument.Parse(
            await login.Content.ReadAsStringAsync());

        return document.RootElement
            .GetProperty("accessToken")
            .GetString()!;
    }
}
