using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using NetSentinel.API.Models.Identity;

namespace NetSentinel.API.Tests;

public sealed class ProfileApiTests : IAsyncLifetime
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
    public async Task Profile_update_persists_display_name_and_preserves_role()
    {
        var (token, _) = await RegisterAsync("profile@example.com");
        const string attemptedEmail = "escalated@example.com";

        var response = await SendAuthorizedAsync(
            HttpMethod.Put,
            "/api/users/me",
            token,
            new
            {
                displayName = "  Updated Name  ",
                email = attemptedEmail,
                roles = new[] { "Admin", "Developer" }
            });

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        using (var document = JsonDocument.Parse(
            await response.Content.ReadAsStringAsync()))
        {
            var root = document.RootElement;
            Assert.Equal("Updated Name", root.GetProperty("displayName").GetString());
            Assert.Equal("profile@example.com", root.GetProperty("email").GetString());
            Assert.DoesNotContain("Admin", root.GetProperty("roles").ToString());
            Assert.DoesNotContain("Developer", root.GetProperty("roles").ToString());
        }

        using var scope = _factory.Services.CreateScope();
        var userManager = scope.ServiceProvider
            .GetRequiredService<UserManager<ApplicationUser>>();

        var user = await userManager.FindByEmailAsync("profile@example.com");
        Assert.NotNull(user);
        Assert.Equal("Updated Name", user.DisplayName);
        Assert.Equal("profile@example.com", user.Email);
        Assert.NotEqual(attemptedEmail, user.Email);

        var roles = await userManager.GetRolesAsync(user);
        Assert.Equal(["Viewer"], roles);
    }

    [Fact]
    public async Task Profile_update_rejects_blank_and_overlong_names()
    {
        var (token, _) = await RegisterAsync("names@example.com");

        var blank = await SendAuthorizedAsync(
            HttpMethod.Put,
            "/api/users/me",
            token,
            new { displayName = "   " });
        Assert.Equal(HttpStatusCode.BadRequest, blank.StatusCode);
        using (var document = JsonDocument.Parse(
            await blank.Content.ReadAsStringAsync()))
        {
            Assert.True(
                document.RootElement
                    .GetProperty("errors")
                    .TryGetProperty("displayName", out var errors));
            Assert.Contains(
                errors.EnumerateArray(),
                value => value.GetString()!.Contains(
                    "required",
                    StringComparison.OrdinalIgnoreCase));
        }

        var overlong = await SendAuthorizedAsync(
            HttpMethod.Put,
            "/api/users/me",
            token,
            new { displayName = new string('a', 101) });
        Assert.Equal(HttpStatusCode.BadRequest, overlong.StatusCode);
    }

    [Fact]
    public async Task Password_change_requires_current_password_and_revokes_refresh_tokens()
    {
        const string oldPassword = "SecurePass1!";
        const string newPassword = "BetterPass2!";
        var (token, refreshToken) = await RegisterAsync(
            "password@example.com",
            oldPassword);

        var wrongCurrent = await SendAuthorizedAsync(
            HttpMethod.Post,
            "/api/users/me/password",
            token,
            new
            {
                currentPassword = "WrongPass1!",
                newPassword
            });
        Assert.Equal(HttpStatusCode.BadRequest, wrongCurrent.StatusCode);
        using (var document = JsonDocument.Parse(
            await wrongCurrent.Content.ReadAsStringAsync()))
        {
            Assert.True(
                document.RootElement
                    .GetProperty("errors")
                    .TryGetProperty("currentPassword", out var errors));
            Assert.Contains(
                errors.EnumerateArray(),
                value => value.GetString()!.Contains(
                    "incorrect",
                    StringComparison.OrdinalIgnoreCase));
        }

        var changed = await SendAuthorizedAsync(
            HttpMethod.Post,
            "/api/users/me/password",
            token,
            new { currentPassword = oldPassword, newPassword });
        Assert.Equal(HttpStatusCode.NoContent, changed.StatusCode);

        var oldLogin = await _client.PostAsJsonAsync("/api/auth/login", new
        {
            email = "password@example.com",
            password = oldPassword
        });
        Assert.Equal(HttpStatusCode.Unauthorized, oldLogin.StatusCode);

        var newLogin = await _client.PostAsJsonAsync("/api/auth/login", new
        {
            email = "password@example.com",
            password = newPassword
        });
        Assert.Equal(HttpStatusCode.OK, newLogin.StatusCode);

        var staleRefresh = await _client.PostAsJsonAsync("/api/auth/refresh", new
        {
            refreshToken
        });
        Assert.Equal(HttpStatusCode.Unauthorized, staleRefresh.StatusCode);
    }

    [Fact]
    public async Task Password_change_rejects_a_weak_new_password()
    {
        var (token, _) = await RegisterAsync("weak-change@example.com");

        var response = await SendAuthorizedAsync(
            HttpMethod.Post,
            "/api/users/me/password",
            token,
            new
            {
                currentPassword = "SecurePass1!",
                newPassword = "short"
            });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        using var document = JsonDocument.Parse(
            await response.Content.ReadAsStringAsync());
        Assert.True(
            document.RootElement
                .GetProperty("errors")
                .TryGetProperty("newPassword", out _));
    }

    [Fact]
    public async Task Profile_and_password_endpoints_require_authentication()
    {
        var update = await _client.PutAsJsonAsync("/api/users/me", new
        {
            displayName = "Anonymous"
        });
        var password = await _client.PostAsJsonAsync(
            "/api/users/me/password",
            new
            {
                currentPassword = "SecurePass1!",
                newPassword = "BetterPass2!"
            });

        Assert.Equal(HttpStatusCode.Unauthorized, update.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, password.StatusCode);
    }

    [Fact]
    public async Task Health_probe_is_anonymous_and_exposes_no_internal_details()
    {
        var response = await _client.GetAsync("/api/health");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = await response.Content.ReadAsStringAsync();
        using var document = JsonDocument.Parse(body);
        var root = document.RootElement;

        Assert.Equal("ok", root.GetProperty("status").GetString());
        Assert.Equal("NetSentinel.API", root.GetProperty("service").GetString());
        Assert.DoesNotContain("database", body, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("connectionstring", body, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("server=", body, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("stack", body, StringComparison.OrdinalIgnoreCase);
    }

    private async Task<(string Token, string RefreshToken)> RegisterAsync(
        string email,
        string password = "SecurePass1!")
    {
        var response = await _client.PostAsJsonAsync("/api/auth/register", new
        {
            displayName = "Profile Tester",
            email,
            password
        });

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        using var document = JsonDocument.Parse(
            await response.Content.ReadAsStringAsync());
        return (
            document.RootElement.GetProperty("accessToken").GetString()!,
            document.RootElement.GetProperty("refreshToken").GetString()!);
    }

    private async Task<HttpResponseMessage> SendAuthorizedAsync(
        HttpMethod method,
        string path,
        string token,
        object body)
    {
        using var request = new HttpRequestMessage(method, path);
        request.Headers.Authorization =
            new AuthenticationHeaderValue("Bearer", token);
        request.Content = JsonContent.Create(body);
        return await _client.SendAsync(request);
    }
}
