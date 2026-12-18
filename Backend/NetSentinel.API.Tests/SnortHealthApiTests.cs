using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;

namespace NetSentinel.API.Tests;

public sealed class SnortHealthApiTests : IAsyncLifetime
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
    public async Task Snort_health_requires_authentication_and_never_claims_engine_state()
    {
        var anonymous = await _client.GetAsync("/api/snort/health");
        Assert.Equal(HttpStatusCode.Unauthorized, anonymous.StatusCode);

        var registration = await _client.PostAsJsonAsync("/api/auth/register", new
        {
            displayName = "Snort Health Viewer",
            email = "snort-health@example.com",
            password = "SecurePass1!"
        });
        registration.EnsureSuccessStatusCode();

        using var document = JsonDocument.Parse(
            await registration.Content.ReadAsStringAsync());
        var token = document.RootElement.GetProperty("accessToken").GetString();

        using var request = new HttpRequestMessage(
            HttpMethod.Get,
            "/api/snort/health");
        request.Headers.Authorization =
            new AuthenticationHeaderValue("Bearer", token);

        var response = await _client.SendAsync(request);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        using var body = JsonDocument.Parse(
            await response.Content.ReadAsStringAsync());
        var root = body.RootElement;

        Assert.False(root.GetProperty("engineStateVerified").GetBoolean());
        Assert.Equal("NotMonitored", root.GetProperty("engineState").GetString());
        Assert.Equal("Disabled", root.GetProperty("ingestionState").GetString());
        Assert.False(root.GetProperty("healthy").GetBoolean());
    }
}
