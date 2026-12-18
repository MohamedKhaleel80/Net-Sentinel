using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.IdentityModel.Tokens;
using NetSentinel.API.Data;
using NetSentinel.API.Models.Identity;
using NetSentinel.API.Services;
using NetSentinel.API.Services.Assistant;

namespace NetSentinel.API.Tests;

public sealed class AssistantApiTests : IAsyncLifetime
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
    public async Task Assistant_endpoints_require_authentication()
    {
        using var capabilities = await _client.GetAsync(
            "/api/assistant/capabilities");
        Assert.Equal(HttpStatusCode.Unauthorized, capabilities.StatusCode);

        using var chat = await _client.PostAsJsonAsync(
            "/api/assistant/chat",
            new { message = "Summarize the current alerts." });
        Assert.Equal(HttpStatusCode.Unauthorized, chat.StatusCode);
    }

    [Fact]
    public async Task Unconfigured_assistant_reports_setup_and_never_fakes_an_answer()
    {
        var token = await RegisterAdminAsync(
            "assistant-unconfigured@example.com");

        using var capabilities = await SendAuthorizedAsync(
            _client,
            HttpMethod.Get,
            "/api/assistant/capabilities",
            token,
            null);
        capabilities.EnsureSuccessStatusCode();

        var capabilitiesBody = await capabilities.Content.ReadAsStringAsync();
        using (var document = JsonDocument.Parse(capabilitiesBody))
        {
            var root = document.RootElement;
            Assert.False(root.GetProperty("configured").GetBoolean());
            Assert.Contains(
                "not configured",
                root.GetProperty("message").GetString()!,
                StringComparison.OrdinalIgnoreCase);

            var tools = root.GetProperty("tools")
                .EnumerateArray()
                .Select(item => item.GetString())
                .Where(name => name != null)
                .ToList();
            Assert.Contains("get_ids_status", tools);
            Assert.Contains("get_recent_alerts", tools);
            Assert.Contains("list_capture_artifacts", tools);

            var notice = root.GetProperty("dataNotice").GetString()!;
            Assert.Contains("cannot", notice, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("block", notice, StringComparison.OrdinalIgnoreCase);
            Assert.Equal(2000, root.GetProperty("maxQuestionLength").GetInt32());
        }

        Assert.DoesNotContain(
            "apiKey",
            capabilitiesBody,
            StringComparison.OrdinalIgnoreCase);

        using var chat = await SendAuthorizedAsync(
            _client,
            HttpMethod.Post,
            "/api/assistant/chat",
            token,
            new { message = "Summarize the current alerts." });

        Assert.Equal(HttpStatusCode.ServiceUnavailable, chat.StatusCode);

        var chatBody = await chat.Content.ReadAsStringAsync();
        Assert.Contains(
            "not configured",
            chatBody,
            StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("\"answer\"", chatBody);
    }

    [Fact]
    public async Task Chat_validates_questions_before_reaching_a_provider()
    {
        var token = await RegisterAdminAsync(
            "assistant-validation@example.com");

        using var blank = await SendAuthorizedAsync(
            _client,
            HttpMethod.Post,
            "/api/assistant/chat",
            token,
            new { message = "   " });

        Assert.Equal(HttpStatusCode.BadRequest, blank.StatusCode);
        Assert.Contains(
            "Enter a question",
            await blank.Content.ReadAsStringAsync());

        using var tooLong = await SendAuthorizedAsync(
            _client,
            HttpMethod.Post,
            "/api/assistant/chat",
            token,
            new { message = new string('a', 2001) });

        Assert.Equal(HttpStatusCode.BadRequest, tooLong.StatusCode);
        Assert.Contains(
            "2000",
            await tooLong.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task Configured_provider_uses_the_allowlisted_tool_loop()
    {
        var provider = new ScriptedAssistantProvider();
        using var factory = _factory.WithWebHostBuilder(builder =>
        {
            builder.ConfigureServices(services =>
            {
                services.RemoveAll<IAssistantProvider>();
                services.AddSingleton<IAssistantProvider>(provider);
            });
        });

        await InitializeFactoryDatabaseAsync(factory);

        using var client = factory.CreateClient();
        var token = CreateAccessToken("assistant-tools@example.com");

        using var response = await SendAuthorizedAsync(
            client,
            HttpMethod.Post,
            "/api/assistant/chat",
            token,
            new { message = "How is the sensor?" });

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        using var document = JsonDocument.Parse(
            await response.Content.ReadAsStringAsync());
        var root = document.RootElement;
        Assert.Equal(
            "The sensor health came from the read-only tool.",
            root.GetProperty("answer").GetString());
        Assert.Equal("Gemini", root.GetProperty("provider").GetString());
        Assert.Equal("fake-gemini", root.GetProperty("model").GetString());

        var used = root.GetProperty("toolsUsed")
            .EnumerateArray()
            .Select(item => item.GetString())
            .ToList();
        Assert.Contains("get_ids_status", used);

        Assert.Equal(2, provider.Requests.Count);

        var availableTools = provider.Requests[0]
            .Tools
            .Select(tool => tool.Name)
            .ToList();
        Assert.Contains("get_ids_status", availableTools);
        Assert.DoesNotContain("block_ip", availableTools);
        Assert.DoesNotContain("execute_command", availableTools);
        Assert.DoesNotContain("query_sql", availableTools);

        Assert.Contains(
            provider.Requests[1].Messages,
            message =>
                message.Role == "tool" &&
                message.ToolName == "get_ids_status" &&
                !string.IsNullOrWhiteSpace(message.Text));
    }

    [Fact]
    public async Task Empty_provider_reply_maps_to_bad_gateway()
    {
        using var factory = _factory.WithWebHostBuilder(builder =>
        {
            builder.ConfigureServices(services =>
            {
                services.RemoveAll<IAssistantProvider>();
                services.AddSingleton<IAssistantProvider>(
                    new EmptyAssistantProvider());
            });
        });

        await InitializeFactoryDatabaseAsync(factory);

        using var client = factory.CreateClient();
        var token = CreateAccessToken("assistant-empty@example.com");

        using var response = await SendAuthorizedAsync(
            client,
            HttpMethod.Post,
            "/api/assistant/chat",
            token,
            new { message = "How is the sensor?" });

        Assert.Equal(HttpStatusCode.BadGateway, response.StatusCode);
        Assert.Contains(
            "empty answer",
            await response.Content.ReadAsStringAsync(),
            StringComparison.OrdinalIgnoreCase);
    }

    private static async Task InitializeFactoryDatabaseAsync(
        Microsoft.AspNetCore.Mvc.Testing.WebApplicationFactory<Program> factory)
    {
        using var scope = factory.Services.CreateScope();
        var database = scope.ServiceProvider
            .GetRequiredService<NetSentinelDbContext>();
        await database.Database.EnsureCreatedAsync();
        await RoleSeeder.SeedAsync(scope.ServiceProvider);
    }

    private static Task<HttpResponseMessage> SendAuthorizedAsync(
        HttpClient client,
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

        return client.SendAsync(request);
    }

    private static string CreateAccessToken(string email)
    {
        var key = new SymmetricSecurityKey(
            Encoding.UTF8.GetBytes(NetSentinelApiFactory.JwtSecret));
        var credentials = new SigningCredentials(
            key,
            SecurityAlgorithms.HmacSha256);
        var token = new JwtSecurityToken(
            issuer: "NetSentinel.API",
            audience: "NetSentinel.Mobile",
            claims:
            [
                new Claim(ClaimTypes.NameIdentifier, "1"),
                new Claim(ClaimTypes.Name, email),
                new Claim(ClaimTypes.Role, "Viewer")
            ],
            expires: DateTime.UtcNow.AddMinutes(10),
            signingCredentials: credentials);

        return new JwtSecurityTokenHandler().WriteToken(token);
    }

    private async Task<string> RegisterAdminAsync(string email)
    {
        const string password = "SecurePass1!";

        var registration = await _client.PostAsJsonAsync(
            "/api/auth/register",
            new
            {
                displayName = "Assistant Tester",
                email,
                password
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
            new { email, password });

        login.EnsureSuccessStatusCode();

        using var document = JsonDocument.Parse(
            await login.Content.ReadAsStringAsync());

        return document.RootElement
            .GetProperty("accessToken")
            .GetString()!;
    }

    private sealed class ScriptedAssistantProvider : IAssistantProvider
    {
        public List<AssistantProviderRequest> Requests { get; } = new();

        public string Name => "Gemini";

        public string Model => "fake-gemini";

        public bool IsConfigured => true;

        public string? ConfigurationIssue => null;

        public Task<AssistantProviderReply> CompleteAsync(
            AssistantProviderRequest request,
            CancellationToken cancellationToken)
        {
            Requests.Add(request);

            if (Requests.Count == 1)
            {
                using var arguments = JsonDocument.Parse("{}");
                return Task.FromResult(
                    new AssistantProviderReply(
                        "I will read the sensor status.",
                        new[]
                        {
                            new AssistantToolCall(
                                "get_ids_status",
                                arguments.RootElement.Clone())
                        }));
            }

            return Task.FromResult(
                new AssistantProviderReply(
                    "The sensor health came from the read-only tool.",
                    Array.Empty<AssistantToolCall>()));
        }
    }

    private sealed class EmptyAssistantProvider : IAssistantProvider
    {
        public string Name => "Gemini";

        public string Model => "fake-gemini";

        public bool IsConfigured => true;

        public string? ConfigurationIssue => null;

        public Task<AssistantProviderReply> CompleteAsync(
            AssistantProviderRequest request,
            CancellationToken cancellationToken) =>
            Task.FromResult(
                new AssistantProviderReply(
                    "   ",
                    Array.Empty<AssistantToolCall>()));
    }
}
