using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using NetSentinel.API.Models.Identity;
using NetSentinel.API.Models.Settings;
using NetSentinel.API.Services;

namespace NetSentinel.API.Tests;

public sealed class DeveloperAccessApiTests : IAsyncLifetime
{
    private const string Password = "SecurePass1!";
    private const string ConfiguredEmail =
        "configured-developer@example.com";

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
    public async Task Diagnostics_require_the_separate_developer_role()
    {
        var viewer = await RegisterAsync("diagnostics-viewer@example.com");
        var admin = await RegisterAsync("diagnostics-admin@example.com");
        await AddRoleAsync(admin.Email, "Admin");
        admin = await LoginAsync(admin.Email);

        var developer = await RegisterAsync("diagnostics-developer@example.com");
        await AddRoleAsync(developer.Email, DeveloperAccountProvisioner.DeveloperRole);
        developer = await LoginAsync(developer.Email);

        var viewerResponse = await GetDiagnosticsAsync(viewer.Token);
        var adminResponse = await GetDiagnosticsAsync(admin.Token);
        var developerResponse = await GetDiagnosticsAsync(developer.Token);

        Assert.Equal(HttpStatusCode.Forbidden, viewerResponse.StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, adminResponse.StatusCode);
        Assert.Equal(HttpStatusCode.OK, developerResponse.StatusCode);

        var body = await developerResponse.Content.ReadAsStringAsync();
        using var document = JsonDocument.Parse(body);
        var root = document.RootElement;

        Assert.True(root.TryGetProperty("checkedAtUtc", out _));
        Assert.True(root.TryGetProperty("backend", out _));
        Assert.True(root.TryGetProperty("database", out _));
        Assert.True(root.TryGetProperty("ids", out _));
        Assert.True(root.TryGetProperty("agent", out _));
        Assert.True(root.TryGetProperty("npcap", out _));
        Assert.True(root.TryGetProperty("ntopng", out _));
        Assert.True(root.TryGetProperty("legacySnort", out _));
        Assert.True(root.TryGetProperty("signalR", out _));
        Assert.True(root.TryGetProperty("runtime", out _));

        var lowered = body.ToLowerInvariant();
        Assert.DoesNotContain("\"password\"", lowered);
        Assert.DoesNotContain("\"secret\"", lowered);
        Assert.DoesNotContain("\"connectionstring\"", lowered);
        Assert.DoesNotContain("\"apikey\"", lowered);
        Assert.DoesNotContain("\"accesstoken\"", lowered);
        Assert.DoesNotContain("\"refreshtoken\"", lowered);
    }

    [Fact]
    public async Task Diagnostics_without_a_token_are_rejected()
    {
        using var request = new HttpRequestMessage(
            HttpMethod.Get,
            "/api/developer/diagnostics");
        var response = await _client.SendAsync(request);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task Diagnostics_are_rate_limited()
    {
        var viewer = await RegisterAsync("diagnostics-limited@example.com");

        var statuses = new List<HttpStatusCode>();
        for (var i = 0; i < 11; i++)
        {
            var response = await GetDiagnosticsAsync(viewer.Token);
            statuses.Add(response.StatusCode);
        }

        Assert.Equal(
            10,
            statuses.Count(status => status == HttpStatusCode.Forbidden));
        Assert.Equal(HttpStatusCode.TooManyRequests, statuses[^1]);
    }

    [Fact]
    public async Task Admin_can_promote_only_the_configured_developer_account()
    {
        var target = await RegisterAsync(ConfiguredEmail);
        var other = await RegisterAsync("not-the-developer@example.com");
        var admin = await RegisterAsync("promotion-admin@example.com");
        await AddRoleAsync(admin.Email, "Admin");
        admin = await LoginAsync(admin.Email);

        var selfPromotion = await PostDeveloperRoleAsync(
            target.Token,
            target.UserId);
        Assert.Equal(HttpStatusCode.Forbidden, selfPromotion.StatusCode);

        var otherPromotion = await PostDeveloperRoleAsync(
            admin.Token,
            other.UserId);
        Assert.Equal(HttpStatusCode.Forbidden, otherPromotion.StatusCode);

        var promotion = await PostDeveloperRoleAsync(
            admin.Token,
            target.UserId);
        Assert.Equal(HttpStatusCode.OK, promotion.StatusCode);

        using (var document = JsonDocument.Parse(
            await promotion.Content.ReadAsStringAsync()))
        {
            var roles = document.RootElement
                .GetProperty("roles")
                .EnumerateArray()
                .Select(role => role.GetString())
                .ToList();

            Assert.Contains("Viewer", roles);
            Assert.Contains(
                DeveloperAccountProvisioner.DeveloperRole,
                roles);
            Assert.DoesNotContain("Admin", roles);
        }

        var promoted = await LoginAsync(ConfiguredEmail);
        var jwt = new JwtSecurityTokenHandler().ReadJwtToken(promoted.Token);
        Assert.Contains(
            jwt.Claims,
            claim => claim.Value == DeveloperAccountProvisioner.DeveloperRole &&
                (claim.Type == "role" || claim.Type == ClaimTypes.Role));
        Assert.Contains(
            jwt.Claims,
            claim => claim.Value == "Viewer" &&
                (claim.Type == "role" || claim.Type == ClaimTypes.Role));
    }

    [Fact]
    public async Task Startup_provisioning_preserves_existing_roles()
    {
        await RegisterAsync(ConfiguredEmail);

        var options = new DeveloperAccessOptions
        {
            Email = ConfiguredEmail,
            ProvisionOnStartup = true
        };

        var first = await DeveloperAccountProvisioner.ProvisionAsync(
            _factory.Services,
            options,
            NullLogger.Instance);
        var second = await DeveloperAccountProvisioner.ProvisionAsync(
            _factory.Services,
            options,
            NullLogger.Instance);

        Assert.True(first);
        Assert.False(second);

        using var scope = _factory.Services.CreateScope();
        var users = scope.ServiceProvider
            .GetRequiredService<UserManager<ApplicationUser>>();
        var user = await users.FindByEmailAsync(ConfiguredEmail);
        Assert.NotNull(user);

        var roles = await users.GetRolesAsync(user!);
        Assert.Contains("Viewer", roles);
        Assert.Contains(
            DeveloperAccountProvisioner.DeveloperRole,
            roles);
        Assert.DoesNotContain("Admin", roles);
    }

    [Fact]
    public async Task Provisioning_without_enablement_does_not_grant_the_role()
    {
        await RegisterAsync(ConfiguredEmail);

        var granted = await DeveloperAccountProvisioner.ProvisionAsync(
            _factory.Services,
            new DeveloperAccessOptions
            {
                Email = ConfiguredEmail,
                ProvisionOnStartup = false
            },
            NullLogger.Instance);

        Assert.False(granted);

        using var scope = _factory.Services.CreateScope();
        var users = scope.ServiceProvider
            .GetRequiredService<UserManager<ApplicationUser>>();
        var user = await users.FindByEmailAsync(ConfiguredEmail);
        var roles = await users.GetRolesAsync(user!);

        Assert.DoesNotContain(
            DeveloperAccountProvisioner.DeveloperRole,
            roles);
    }

    private async Task<TestAccount> RegisterAsync(string email)
    {
        var response = await _client.PostAsJsonAsync(
            "/api/auth/register",
            new
            {
                displayName = "Developer Access Test",
                email,
                password = Password
            });

        response.EnsureSuccessStatusCode();

        using var document = JsonDocument.Parse(
            await response.Content.ReadAsStringAsync());
        var root = document.RootElement;

        return new TestAccount(
            root.GetProperty("userId").GetInt32(),
            root.GetProperty("email").GetString()!,
            root.GetProperty("accessToken").GetString()!);
    }

    private async Task<TestAccount> LoginAsync(string email)
    {
        var response = await _client.PostAsJsonAsync(
            "/api/auth/login",
            new
            {
                email,
                password = Password
            });

        response.EnsureSuccessStatusCode();

        using var document = JsonDocument.Parse(
            await response.Content.ReadAsStringAsync());
        var root = document.RootElement;

        return new TestAccount(
            root.GetProperty("userId").GetInt32(),
            root.GetProperty("email").GetString()!,
            root.GetProperty("accessToken").GetString()!);
    }

    private async Task AddRoleAsync(string email, string role)
    {
        using var scope = _factory.Services.CreateScope();
        var users = scope.ServiceProvider
            .GetRequiredService<UserManager<ApplicationUser>>();
        var user = await users.FindByEmailAsync(email);
        Assert.NotNull(user);

        var result = await users.AddToRoleAsync(user!, role);
        Assert.True(result.Succeeded);
    }

    private async Task<HttpResponseMessage> GetDiagnosticsAsync(
        string token)
    {
        using var request = new HttpRequestMessage(
            HttpMethod.Get,
            "/api/developer/diagnostics");
        request.Headers.Authorization =
            new AuthenticationHeaderValue("Bearer", token);

        return await _client.SendAsync(request);
    }

    private async Task<HttpResponseMessage> PostDeveloperRoleAsync(
        string token,
        int userId)
    {
        using var request = new HttpRequestMessage(
            HttpMethod.Post,
            $"/api/users/{userId}/developer-role");
        request.Headers.Authorization =
            new AuthenticationHeaderValue("Bearer", token);

        return await _client.SendAsync(request);
    }

    private sealed record TestAccount(int UserId, string Email, string Token);
}
