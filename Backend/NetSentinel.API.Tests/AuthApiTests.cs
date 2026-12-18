using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using NetSentinel.API.Data;
using NetSentinel.API.Models.Identity;

namespace NetSentinel.API.Tests;

public sealed class AuthApiTests : IAsyncLifetime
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
    public async Task Register_creates_viewer_with_hashed_password_and_token()
    {
        const string email = "Analyst@Example.com";
        const string password = "SecurePass1!";

        var response = await _client.PostAsJsonAsync("/api/auth/register", new
        {
            displayName = "  New Analyst  ",
            email,
            password,
        });

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var body = await response.Content.ReadAsStringAsync();
        using var document = JsonDocument.Parse(body);
        var root = document.RootElement;

        Assert.Equal("New Analyst", root.GetProperty("displayName").GetString());
        Assert.Equal("analyst@example.com", root.GetProperty("email").GetString());
        Assert.False(string.IsNullOrWhiteSpace(
            root.GetProperty("accessToken").GetString()));
        Assert.False(string.IsNullOrWhiteSpace(
            root.GetProperty("refreshToken").GetString()));
        Assert.DoesNotContain("passwordHash", body, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(password, body);

        var token = new JwtSecurityTokenHandler()
            .ReadJwtToken(root.GetProperty("accessToken").GetString());
        Assert.Contains(token.Claims, claim =>
            claim.Value == "Viewer" &&
            (claim.Type == "role" || claim.Type == ClaimTypes.Role));

        using var scope = _factory.Services.CreateScope();
        var userManager = scope.ServiceProvider
            .GetRequiredService<UserManager<ApplicationUser>>();
        var db = scope.ServiceProvider.GetRequiredService<NetSentinelDbContext>();

        var user = await userManager.FindByEmailAsync("analyst@example.com");
        Assert.NotNull(user);
        Assert.NotNull(user.PasswordHash);
        Assert.NotEqual(password, user.PasswordHash);

        var hasher = new PasswordHasher<ApplicationUser>();
        Assert.NotEqual(
            PasswordVerificationResult.Failed,
            hasher.VerifyHashedPassword(user, user.PasswordHash!, password));

        var roles = await userManager.GetRolesAsync(user);
        Assert.Equal(["Viewer"], roles);
        Assert.Single(db.Users);
    }

    [Fact]
    public async Task Register_duplicate_email_returns_generic_conflict()
    {
        var first = await _client.PostAsJsonAsync("/api/auth/register", new
        {
            displayName = "First",
            email = "duplicate@example.com",
            password = "SecurePass1!",
        });
        Assert.Equal(HttpStatusCode.OK, first.StatusCode);

        var second = await _client.PostAsJsonAsync("/api/auth/register", new
        {
            displayName = "Second",
            email = "DUPLICATE@example.com",
            password = "SecurePass1!",
        });

        Assert.Equal(HttpStatusCode.Conflict, second.StatusCode);

        var body = await second.Content.ReadAsStringAsync();
        Assert.Contains("could not be created", body, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("duplicate@example.com", body, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("already", body, StringComparison.OrdinalIgnoreCase);

        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<NetSentinelDbContext>();
        Assert.Single(db.Users);
    }

    [Fact]
    public async Task Register_invalid_fields_returns_structured_validation_errors()
    {
        var blankName = await _client.PostAsJsonAsync("/api/auth/register", new
        {
            displayName = "   ",
            email = "valid@example.com",
            password = "SecurePass1!",
        });

        Assert.Equal(HttpStatusCode.BadRequest, blankName.StatusCode);
        using (var document = JsonDocument.Parse(
            await blankName.Content.ReadAsStringAsync()))
        {
            var errors = document.RootElement.GetProperty("errors");
            Assert.True(errors.TryGetProperty("displayName", out var displayName));
            Assert.Contains(
                displayName.EnumerateArray(),
                value => value.GetString()!.Contains("required", StringComparison.OrdinalIgnoreCase));
        }

        var weakPassword = await _client.PostAsJsonAsync("/api/auth/register", new
        {
            displayName = "Analyst",
            email = "weak@example.com",
            password = "short",
        });

        Assert.Equal(HttpStatusCode.BadRequest, weakPassword.StatusCode);
        using var weakDocument = JsonDocument.Parse(
            await weakPassword.Content.ReadAsStringAsync());
        Assert.True(weakDocument.RootElement.TryGetProperty("errors", out _));
    }

    [Fact]
    public async Task Login_uses_generic_failure_for_wrong_password_and_unknown_email()
    {
        await _client.PostAsJsonAsync("/api/auth/register", new
        {
            displayName = "Login User",
            email = "login@example.com",
            password = "SecurePass1!",
        });

        var wrongPassword = await _client.PostAsJsonAsync("/api/auth/login", new
        {
            email = "login@example.com",
            password = "WrongPass1!",
        });

        var unknownEmail = await _client.PostAsJsonAsync("/api/auth/login", new
        {
            email = "missing@example.com",
            password = "SecurePass1!",
        });

        Assert.Equal(HttpStatusCode.Unauthorized, wrongPassword.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, unknownEmail.StatusCode);

        using var wrongDocument = JsonDocument.Parse(
            await wrongPassword.Content.ReadAsStringAsync());
        using var unknownDocument = JsonDocument.Parse(
            await unknownEmail.Content.ReadAsStringAsync());

        var wrongMessage = wrongDocument.RootElement.GetProperty("message").GetString();
        var unknownMessage = unknownDocument.RootElement.GetProperty("message").GetString();

        Assert.Equal("Invalid email or password.", wrongMessage);
        Assert.Equal(wrongMessage, unknownMessage);

        var valid = await _client.PostAsJsonAsync("/api/auth/login", new
        {
            email = "LOGIN@example.com",
            password = "SecurePass1!",
        });
        Assert.Equal(HttpStatusCode.OK, valid.StatusCode);
    }

    [Fact]
    public async Task Traffic_endpoints_require_a_valid_jwt()
    {
        var summary = await _client.GetAsync("/api/traffic/summary");
        var health = await _client.GetAsync("/api/traffic/health");
        var host = await _client.GetAsync("/api/traffic/hosts?page=1");

        Assert.Equal(HttpStatusCode.Unauthorized, summary.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, health.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, host.StatusCode);
    }

    [Fact]
    public async Task Authenticated_user_can_read_current_profile_but_not_admin_list()
    {
        var registration = await _client.PostAsJsonAsync("/api/auth/register", new
        {
            displayName = "Viewer",
            email = "viewer@example.com",
            password = "SecurePass1!",
        });
        var token = await ReadTokenAsync(registration);

        using var request = new HttpRequestMessage(HttpMethod.Get, "/api/users/me");
        request.Headers.Authorization =
            new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", token);
        var me = await _client.SendAsync(request);

        using var adminRequest = new HttpRequestMessage(HttpMethod.Get, "/api/users");
        adminRequest.Headers.Authorization =
            new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", token);
        var users = await _client.SendAsync(adminRequest);

        Assert.Equal(HttpStatusCode.OK, me.StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, users.StatusCode);
    }

    private static async Task<string> ReadTokenAsync(HttpResponseMessage response)
    {
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        using var document = JsonDocument.Parse(
            await response.Content.ReadAsStringAsync());
        return document.RootElement.GetProperty("accessToken").GetString()!;
    }
}
