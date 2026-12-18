using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using NetSentinel.API.Data;
using NetSentinel.API.Models.Entities;
using NetSentinel.API.Models.Identity;
using NetSentinel.API.Services.Interfaces;

namespace NetSentinel.API.Tests;

/// <summary>
/// Regression coverage for the Analyze lifecycle: availability metadata,
/// paged history, duplicate active requests, cancellation ordering and stale
/// cleanup. These tests use the real API pipeline and an isolated in-memory
/// database.
/// </summary>
public sealed class AnalysisLifecycleApiTests : IAsyncLifetime
{
    private const string AgentKey = "test-ids-api-key";
    private const string SensorId = "analysis-sensor-01";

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
    public async Task Availability_separates_agent_connectivity_engine_and_queue()
    {
        var token = await RegisterAdminAsync(
            "availability-admin@example.com");

        var before = await GetAuthorizedAsync(
            "/api/analysis/availability",
            token);
        before.EnsureSuccessStatusCode();

        using (var document = JsonDocument.Parse(
            await before.Content.ReadAsStringAsync()))
        {
            var root = document.RootElement;
            Assert.False(root.GetProperty("agentAvailable").GetBoolean());
            Assert.False(root.GetProperty("engineReady").GetBoolean());
            Assert.Equal(0, root.GetProperty("queuedJobCount").GetInt32());
            Assert.True(
                root.GetProperty("message")
                    .GetString()!
                    .Contains("offline", StringComparison.OrdinalIgnoreCase));
        }

        var heartbeat = await SendHeartbeatAsync();
        heartbeat.EnsureSuccessStatusCode();

        var artifactId = await CreateArtifactAsync(token, "availability.pcap");
        var jobId = await CreateJobAsync(token, artifactId);

        var after = await GetAuthorizedAsync(
            "/api/analysis/availability",
            token);
        after.EnsureSuccessStatusCode();

        using (var document = JsonDocument.Parse(
            await after.Content.ReadAsStringAsync()))
        {
            var root = document.RootElement;
            Assert.True(root.GetProperty("agentAvailable").GetBoolean());
            Assert.True(root.GetProperty("engineReady").GetBoolean());
            Assert.Equal(
                SensorId,
                root.GetProperty("sensorId").GetString());
            Assert.Equal(
                "8.0.8",
                root.GetProperty("engineVersion").GetString());
            Assert.True(
                root.GetProperty("heartbeatIsCurrent").GetBoolean());
            Assert.True(
                root.GetProperty("heartbeatAgeSeconds").GetDouble() >= 0);
            Assert.Equal(1, root.GetProperty("queuedJobCount").GetInt32());
            Assert.Equal(0, root.GetProperty("processingJobCount").GetInt32());

            var engineMessage =
                root.GetProperty("engineMessage").GetString()!;
            Assert.True(
                engineMessage.Contains(
                    "does not require live capture",
                    StringComparison.OrdinalIgnoreCase));
        }

        var claimed = await ClaimAsync();
        Assert.Equal(jobId, claimed);

        var processing = await GetAuthorizedAsync(
            "/api/analysis/availability",
            token);
        processing.EnsureSuccessStatusCode();

        using (var document = JsonDocument.Parse(
            await processing.Content.ReadAsStringAsync()))
        {
            var root = document.RootElement;
            Assert.Equal(0, root.GetProperty("queuedJobCount").GetInt32());
            Assert.Equal(1, root.GetProperty("processingJobCount").GetInt32());
        }
    }

    [Fact]
    public async Task Paged_history_supports_filters_pagination_and_multiple_attempts()
    {
        var token = await RegisterAdminAsync(
            "paged-admin@example.com");

        var artifactA = await CreateArtifactAsync(token, "first.pcap");
        var artifactB = await CreateArtifactAsync(token, "second.pcap");

        var artifactsPage = await GetAuthorizedAsync(
            "/api/artifacts/paged?page=1&pageSize=1",
            token);
        artifactsPage.EnsureSuccessStatusCode();

        using (var document = JsonDocument.Parse(
            await artifactsPage.Content.ReadAsStringAsync()))
        {
            var root = document.RootElement;
            Assert.Equal(1, root.GetProperty("page").GetInt32());
            Assert.Equal(1, root.GetProperty("pageSize").GetInt32());
            Assert.Equal(2, root.GetProperty("totalCount").GetInt32());
            Assert.Equal(2, root.GetProperty("totalPages").GetInt32());
            Assert.True(root.GetProperty("hasNextPage").GetBoolean());
            Assert.Equal(1, root.GetProperty("items").GetArrayLength());
        }

        var capturesOnly = await GetAuthorizedAsync(
            "/api/artifacts/paged?kind=Capture",
            token);
        capturesOnly.EnsureSuccessStatusCode();

        using (var document = JsonDocument.Parse(
            await capturesOnly.Content.ReadAsStringAsync()))
        {
            Assert.Equal(
                0,
                document.RootElement.GetProperty("totalCount").GetInt32());
        }

        var invalidKind = await GetAuthorizedAsync(
            "/api/artifacts/paged?kind=Other",
            token);
        Assert.Equal(HttpStatusCode.BadRequest, invalidKind.StatusCode);

        // First attempt is cancelled, then a second attempt is created. Both
        // attempts must remain visible in history.
        var firstAttempt = await CreateJobAsync(token, artifactA);
        var cancelled = await CancelAsync(token, firstAttempt);
        Assert.Equal("Cancelled", cancelled.Status);

        var secondAttempt = await CreateJobAsync(token, artifactA);
        Assert.NotEqual(firstAttempt, secondAttempt);

        var otherAttempt = await CreateJobAsync(token, artifactB);
        Assert.NotEqual(secondAttempt, otherAttempt);

        // A retry tap while an attempt is active returns that same attempt and
        // does not create a duplicate row.
        var duplicate = await CreateJobAsync(token, artifactA);
        Assert.Equal(secondAttempt, duplicate);

        var allJobs = await GetAuthorizedAsync(
            "/api/analysis/jobs/paged?page=1&pageSize=10",
            token);
        allJobs.EnsureSuccessStatusCode();

        using (var document = JsonDocument.Parse(
            await allJobs.Content.ReadAsStringAsync()))
        {
            var root = document.RootElement;
            Assert.Equal(3, root.GetProperty("totalCount").GetInt32());
            Assert.Equal(1, root.GetProperty("totalPages").GetInt32());
            Assert.Equal(3, root.GetProperty("items").GetArrayLength());
        }

        var cancelledOnly = await GetAuthorizedAsync(
            "/api/analysis/jobs/paged?status=Cancelled",
            token);
        cancelledOnly.EnsureSuccessStatusCode();

        using (var document = JsonDocument.Parse(
            await cancelledOnly.Content.ReadAsStringAsync()))
        {
            var root = document.RootElement;
            Assert.Equal(1, root.GetProperty("totalCount").GetInt32());
            Assert.Equal(
                firstAttempt,
                root.GetProperty("items")[0].GetProperty("id").GetGuid());
        }

        var activeOnly = await GetAuthorizedAsync(
            "/api/analysis/jobs/paged?status=Active&pageSize=1",
            token);
        activeOnly.EnsureSuccessStatusCode();

        using (var document = JsonDocument.Parse(
            await activeOnly.Content.ReadAsStringAsync()))
        {
            var root = document.RootElement;
            Assert.Equal(2, root.GetProperty("totalCount").GetInt32());
            Assert.Equal(2, root.GetProperty("totalPages").GetInt32());
            Assert.True(root.GetProperty("hasNextPage").GetBoolean());
            Assert.True(
                root.GetProperty("items")[0]
                    .GetProperty("isActive")
                    .GetBoolean());
            Assert.True(
                root.GetProperty("items")[0]
                    .GetProperty("canCancel")
                    .GetBoolean());
        }

        var byArtifact = await GetAuthorizedAsync(
            $"/api/analysis/jobs/paged?artifactId={artifactA:D}",
            token);
        byArtifact.EnsureSuccessStatusCode();

        using (var document = JsonDocument.Parse(
            await byArtifact.Content.ReadAsStringAsync()))
        {
            Assert.Equal(
                2,
                document.RootElement.GetProperty("totalCount").GetInt32());
        }

        var invalidStatus = await GetAuthorizedAsync(
            "/api/analysis/jobs/paged?status=Running",
            token);
        Assert.Equal(HttpStatusCode.BadRequest, invalidStatus.StatusCode);
    }

    [Fact]
    public async Task Queued_cancel_is_terminal_and_a_second_cancel_conflicts()
    {
        var token = await RegisterAdminAsync(
            "queued-cancel-admin@example.com");
        var artifactId = await CreateArtifactAsync(token, "queued-cancel.pcap");
        var jobId = await CreateJobAsync(token, artifactId);

        var queued = await GetJobAsync(token, jobId);
        Assert.Equal("Queued", queued.Status);
        Assert.True(queued.IsActive);
        Assert.True(queued.CanCancel);

        var cancelled = await CancelAsync(token, jobId);
        Assert.Equal("Cancelled", cancelled.Status);
        Assert.True(cancelled.CancelRequested);
        Assert.False(cancelled.IsActive);
        Assert.False(cancelled.CanCancel);
        Assert.Null(cancelled.Error);
        Assert.True(
            cancelled.ProgressMessage!
                .Contains(
                    "before an Agent claimed",
                    StringComparison.OrdinalIgnoreCase));

        var detail = await GetJobAsync(token, jobId);
        Assert.Equal("Cancelled", detail.Status);

        var second = await SendAuthorizedAsync(
            HttpMethod.Post,
            $"/api/analysis/jobs/{jobId:D}/cancel",
            token,
            new { });
        Assert.Equal(HttpStatusCode.Conflict, second.StatusCode);
    }

    [Fact]
    public async Task Processing_cancel_waits_for_agent_and_failure_keeps_cancelled()
    {
        var token = await RegisterAdminAsync(
            "processing-cancel-admin@example.com");
        var artifactId = await CreateArtifactAsync(
            token,
            "processing-cancel.pcap");
        var jobId = await CreateJobAsync(token, artifactId);

        Assert.Equal(jobId, await ClaimAsync());

        var processing = await GetJobAsync(token, jobId);
        Assert.Equal("Processing", processing.Status);
        Assert.True(processing.IsActive);
        Assert.True(processing.CanCancel);

        var cancel = await CancelAsync(token, jobId);

        Assert.Equal("Processing", cancel.Status);
        Assert.True(cancel.CancelRequested);
        Assert.True(cancel.IsActive);
        Assert.False(cancel.CanCancel);
        Assert.True(
            cancel.ProgressMessage!
                .Contains(
                    "Cancellation requested",
                    StringComparison.OrdinalIgnoreCase));

        var progress = await SendProgressAsync(
            jobId,
            "Parsing EVE JSON.");
        progress.EnsureSuccessStatusCode();

        using (var document = JsonDocument.Parse(
            await progress.Content.ReadAsStringAsync()))
        {
            Assert.True(
                document.RootElement
                    .GetProperty("cancelRequested")
                    .GetBoolean());
        }

        // A completion that arrives after cancellation was accepted is
        // rejected and must not resurrect the job.
        var complete = await SendCompleteAsync(jobId);
        Assert.Equal(HttpStatusCode.Conflict, complete.StatusCode);

        var cancelled = await GetJobAsync(token, jobId);
        Assert.Equal("Cancelled", cancelled.Status);
        Assert.True(cancelled.CancelRequested);
        Assert.False(cancelled.IsActive);
        Assert.Null(cancelled.Error);

        // A late Agent failure also keeps the terminal Cancelled state.
        var fail = await SendAgentAsync(
            HttpMethod.Post,
            $"/api/agent/analysis/{jobId:D}/fail",
            new
            {
                sensorId = SensorId,
                error = "Suricata exited after cancellation."
            });
        fail.EnsureSuccessStatusCode();

        var afterFail = await GetJobAsync(token, jobId);
        Assert.Equal("Cancelled", afterFail.Status);
        Assert.Null(afterFail.Error);

        // The Agent cancellation report is idempotent for an already
        // cancelled job.
        var agentCancel = await SendAgentAsync(
            HttpMethod.Post,
            $"/api/agent/analysis/{jobId:D}/cancelled",
            new
            {
                sensorId = SensorId,
                reason = "Suricata stopped for the operator."
            });
        agentCancel.EnsureSuccessStatusCode();
    }

    [Fact]
    public async Task Stale_cleanup_uses_max_agent_timeout_and_respects_cancellation()
    {
        var token = await RegisterAdminAsync(
            "stale-admin@example.com");

        var timedOutArtifact = await CreateArtifactAsync(
            token,
            "stale-timeout.pcap");
        var cancelledArtifact = await CreateArtifactAsync(
            token,
            "stale-cancelled.pcap");
        var freshArtifact = await CreateArtifactAsync(
            token,
            "fresh-processing.pcap");
        var queuedArtifact = await CreateArtifactAsync(
            token,
            "stale-queued.pcap");

        var timedOutId = await CreateJobAsync(token, timedOutArtifact);
        var cancelledId = await CreateJobAsync(token, cancelledArtifact);
        var freshId = await CreateJobAsync(token, freshArtifact);
        var queuedId = await CreateJobAsync(token, queuedArtifact);

        Assert.Equal(timedOutId, await ClaimAsync());
        Assert.Equal(cancelledId, await ClaimAsync());
        Assert.Equal(freshId, await ClaimAsync());

        var cancel = await CancelAsync(token, cancelledId);
        Assert.True(cancel.CancelRequested);

        var staleTime = DateTimeOffset.UtcNow.AddSeconds(-3901);
        var queuedTime = DateTimeOffset.UtcNow.AddDays(-3);

        using (var scope = _factory.Services.CreateScope())
        {
            var database = scope.ServiceProvider
                .GetRequiredService<NetSentinelDbContext>();

            var timedOut = await database.AnalysisJobs.SingleAsync(
                x => x.Id == timedOutId);
            timedOut.StartedAt = staleTime;

            var cancelledJob = await database.AnalysisJobs.SingleAsync(
                x => x.Id == cancelledId);
            cancelledJob.StartedAt = staleTime;

            var fresh = await database.AnalysisJobs.SingleAsync(
                x => x.Id == freshId);
            fresh.StartedAt = DateTimeOffset.UtcNow.AddSeconds(-3899);

            var queued = await database.AnalysisJobs.SingleAsync(
                x => x.Id == queuedId);
            queued.CreatedAt = queuedTime;

            await database.SaveChangesAsync();

            var analysis = scope.ServiceProvider
                .GetRequiredService<IAnalysisService>();
            await analysis.CleanupStaleJobsAsync();
        }

        var timedOutSnapshot = await GetJobAsync(token, timedOutId);
        Assert.Equal("Failed", timedOutSnapshot.Status);
        Assert.True(
            timedOutSnapshot.Error!
                .Contains(
                    "stopped reporting progress",
                    StringComparison.OrdinalIgnoreCase));

        var cancelledSnapshot = await GetJobAsync(token, cancelledId);
        Assert.Equal("Cancelled", cancelledSnapshot.Status);
        Assert.Null(cancelledSnapshot.Error);

        var freshSnapshot = await GetJobAsync(token, freshId);
        Assert.Equal("Processing", freshSnapshot.Status);
        Assert.True(freshSnapshot.IsActive);

        var queuedSnapshot = await GetJobAsync(token, queuedId);
        Assert.Equal("Failed", queuedSnapshot.Status);
        Assert.True(
            queuedSnapshot.Error!
                .Contains(
                    "within two days",
                    StringComparison.OrdinalIgnoreCase));
    }

    private async Task<Guid> CreateArtifactAsync(
        string token,
        string fileName)
    {
        using var form = new MultipartFormDataContent();
        var file = new ByteArrayContent(MinimalPcap);
        file.Headers.ContentType =
            new MediaTypeHeaderValue("application/vnd.tcpdump.pcap");
        form.Add(file, "file", fileName);

        var response = await SendAuthorizedAsync(
            HttpMethod.Post,
            "/api/artifacts",
            token,
            form);
        response.EnsureSuccessStatusCode();

        using var document = JsonDocument.Parse(
            await response.Content.ReadAsStringAsync());

        return document.RootElement.GetProperty("id").GetGuid();
    }

    private async Task<Guid> CreateJobAsync(string token, Guid artifactId)
    {
        var response = await SendAuthorizedAsync(
            HttpMethod.Post,
            "/api/analysis/jobs",
            token,
            new { artifactId });
        response.EnsureSuccessStatusCode();

        var job = await ReadJobAsync(response);
        return job.Id;
    }

    private async Task<JobSnapshot> GetJobAsync(string token, Guid id)
    {
        var response = await GetAuthorizedAsync(
            $"/api/analysis/jobs/{id:D}",
            token);
        response.EnsureSuccessStatusCode();
        return await ReadJobAsync(response);
    }

    private async Task<JobSnapshot> CancelAsync(string token, Guid id)
    {
        var response = await SendAuthorizedAsync(
            HttpMethod.Post,
            $"/api/analysis/jobs/{id:D}/cancel",
            token,
            new { });
        response.EnsureSuccessStatusCode();
        return await ReadJobAsync(response);
    }

    private static async Task<JobSnapshot> ReadJobAsync(
        HttpResponseMessage response)
    {
        using var document = JsonDocument.Parse(
            await response.Content.ReadAsStringAsync());

        var root = document.RootElement;

        return new JobSnapshot(
            root.GetProperty("id").GetGuid(),
            root.GetProperty("status").GetString()!,
            root.GetProperty("cancelRequested").GetBoolean(),
            root.GetProperty("isActive").GetBoolean(),
            root.GetProperty("canCancel").GetBoolean(),
            root.TryGetProperty("progressMessage", out var progress) &&
            progress.ValueKind == JsonValueKind.String
                ? progress.GetString()
                : null,
            root.TryGetProperty("error", out var error) &&
            error.ValueKind == JsonValueKind.String
                ? error.GetString()
                : null);
    }

    private async Task<Guid> ClaimAsync()
    {
        var response = await SendAgentAsync(
            HttpMethod.Post,
            "/api/agent/analysis/claim",
            new { sensorId = SensorId });
        response.EnsureSuccessStatusCode();

        using var document = JsonDocument.Parse(
            await response.Content.ReadAsStringAsync());

        return document.RootElement.GetProperty("id").GetGuid();
    }

    private Task<HttpResponseMessage> SendProgressAsync(
        Guid id,
        string message) =>
        SendAgentAsync(
            HttpMethod.Post,
            $"/api/agent/analysis/{id:D}/progress",
            new
            {
                sensorId = SensorId,
                message
            });

    private Task<HttpResponseMessage> SendCompleteAsync(Guid id) =>
        SendAgentAsync(
            HttpMethod.Post,
            $"/api/agent/analysis/{id:D}/complete",
            new
            {
                sensorId = SensorId,
                engine = "suricata",
                engineVersion = "8.0.8",
                result = new { }
            });

    private Task<HttpResponseMessage> SendHeartbeatAsync() =>
        SendAgentAsync(
            HttpMethod.Post,
            "/api/ids/heartbeat",
            new
            {
                sensorId = SensorId,
                name = "Analysis Test Sensor",
                hostName = "ANALYSIS-HOST",
                agentVersion = "1.0.0",
                engine = "suricata",
                engineVersion = "8.0.8",
                status = "Running",
                agentStatus = "Running",
                captureStatus = "Stopped",
                monitoringMode = "HostMonitoring",
                pendingQueueCount = 0,
                queueCapacity = 100000,
                deliveredEventCount = 0,
                rulesetVersion = "netsentinel-1",
                interfaces = Array.Empty<object>()
            });

    private Task<HttpResponseMessage> SendAgentAsync(
        HttpMethod method,
        string path,
        object body)
    {
        var request = new HttpRequestMessage(method, path)
        {
            Content = JsonContent.Create(body)
        };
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

    private async Task<string> RegisterAdminAsync(string email)
    {
        var registration = await _client.PostAsJsonAsync(
            "/api/auth/register",
            new
            {
                displayName = "Analysis Tester",
                email,
                password = "SecurePass1!"
            });

        registration.EnsureSuccessStatusCode();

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

    private sealed record JobSnapshot(
        Guid Id,
        string Status,
        bool CancelRequested,
        bool IsActive,
        bool CanCancel,
        string? ProgressMessage,
        string? Error);
}
