using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Options;
using NetSentinel.API.Models.Settings;
using NetSentinel.API.Services.Assistant;
using Xunit;

namespace NetSentinel.API.Tests;

public sealed class GeminiAssistantProviderTests
{
    [Fact]
    public async Task Gemini_payload_omits_unsupported_tool_schema_keys()
    {
        var handler = new CapturingHandler();
        var provider = new GeminiAssistantProvider(
            new StubHttpClientFactory(handler),
            Options.Create(new AssistantOptions
            {
                Gemini = new GeminiAssistantOptions
                {
                    ApiKey = "test-key-not-for-logs",
                    Model = "gemini-test",
                    BaseUrl = "https://gemini.example.test/v1beta"
                }
            }));

        var reply = await provider.CompleteAsync(
            new AssistantProviderRequest(
                "system prompt",
                new[] { new AssistantProviderMessage("user", "hello") },
                new[]
                {
                    new AssistantToolDefinition(
                        "get_recent_alerts",
                        "Read alerts.",
                        new JsonObject
                        {
                            ["type"] = "object",
                            ["properties"] = new JsonObject
                            {
                                ["limit"] = new JsonObject
                                {
                                    ["type"] = "integer",
                                    ["minimum"] = 1,
                                    ["maximum"] = 25
                                }
                            },
                            ["required"] = new JsonArray("limit"),
                            ["additionalProperties"] = false,
                            ["$schema"] = "https://json-schema.org/draft/2020-12/schema"
                        })
                }),
            CancellationToken.None);

        Assert.Equal("OK", reply.Text);
        Assert.NotNull(handler.RequestBody);

        using var document = JsonDocument.Parse(handler.RequestBody!);
        var declarations = document.RootElement
            .GetProperty("tools")[0]
            .GetProperty("functionDeclarations");
        var parameters = declarations[0].GetProperty("parameters");

        Assert.Equal("object", parameters.GetProperty("type").GetString());
        Assert.False(parameters.TryGetProperty("additionalProperties", out _));
        Assert.False(parameters.TryGetProperty("$schema", out _));
        Assert.True(parameters.GetProperty("properties").TryGetProperty("limit", out _));

        Assert.DoesNotContain("additionalProperties", handler.RequestBody);
        Assert.DoesNotContain("$schema", handler.RequestBody);
        Assert.DoesNotContain("test-key-not-for-logs", handler.RequestBody);
        Assert.Equal("test-key-not-for-logs", handler.ApiKey);
        Assert.Equal(
            "https://gemini.example.test/v1beta/models/gemini-test:generateContent",
            handler.RequestUri);
    }

    [Fact]
    public async Task Gemini_payload_replays_thought_signature_for_tool_calls()
    {
        var handler = new CapturingHandler();
        var provider = new GeminiAssistantProvider(
            new StubHttpClientFactory(handler),
            Options.Create(new AssistantOptions
            {
                Gemini = new GeminiAssistantOptions
                {
                    ApiKey = "test-key-not-for-logs",
                    Model = "gemini-test",
                    BaseUrl = "https://gemini.example.test/v1beta"
                }
            }));

        using var arguments = JsonDocument.Parse("{}");

        await provider.CompleteAsync(
            new AssistantProviderRequest(
                "system prompt",
                new[]
                {
                    new AssistantProviderMessage("user", "sensor status?"),
                    new AssistantProviderMessage(
                        "assistant",
                        null,
                        new[]
                        {
                            new AssistantToolCall(
                                "get_ids_status",
                                arguments.RootElement.Clone(),
                                "thought-signature-abc")
                        }),
                    new AssistantProviderMessage(
                        "tool",
                        "{\"status\":\"online\"}",
                        ToolName: "get_ids_status")
                },
                Array.Empty<AssistantToolDefinition>()),
            CancellationToken.None);

        Assert.NotNull(handler.RequestBody);
        Assert.Contains("\"thoughtSignature\":\"thought-signature-abc\"", handler.RequestBody);
    }

    [Fact]
    public async Task Gemini_parses_thought_signature_from_function_call_parts()
    {
        var handler = new CapturingHandler
        {
            ResponseBody = """
                {
                  "candidates": [
                    {
                      "content": {
                        "parts": [
                          {
                            "functionCall": { "name": "get_ids_status", "args": {} },
                            "thoughtSignature": "signature-from-gemini"
                          }
                        ]
                      },
                      "finishReason": "STOP"
                    }
                  ]
                }
                """
        };
        var provider = new GeminiAssistantProvider(
            new StubHttpClientFactory(handler),
            Options.Create(new AssistantOptions
            {
                Gemini = new GeminiAssistantOptions
                {
                    ApiKey = "test-key-not-for-logs",
                    Model = "gemini-test",
                    BaseUrl = "https://gemini.example.test/v1beta"
                }
            }));

        var reply = await provider.CompleteAsync(
            new AssistantProviderRequest(
                "system prompt",
                new[] { new AssistantProviderMessage("user", "sensor status?") },
                Array.Empty<AssistantToolDefinition>()),
            CancellationToken.None);

        var call = Assert.Single(reply.ToolCalls);
        Assert.Equal("get_ids_status", call.Name);
        Assert.Equal("signature-from-gemini", call.ThoughtSignature);
    }

    private sealed class StubHttpClientFactory : IHttpClientFactory
    {
        private readonly HttpClient _client;

        public StubHttpClientFactory(HttpMessageHandler handler)
        {
            _client = new HttpClient(handler);
        }

        public HttpClient CreateClient(string name) => _client;
    }

    private sealed class CapturingHandler : HttpMessageHandler
    {
        public string? RequestBody { get; private set; }

        public string? ApiKey { get; private set; }

        public string? RequestUri { get; private set; }

        public string ResponseBody { get; set; } =
            """
            {
              "candidates": [
                {
                  "content": { "parts": [ { "text": "OK" } ] },
                  "finishReason": "STOP"
                }
              ]
            }
            """;

        protected override async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            RequestBody = request.Content == null
                ? null
                : await request.Content.ReadAsStringAsync(cancellationToken);
            ApiKey = request.Headers.TryGetValues("x-goog-api-key", out var values)
                ? string.Join(",", values)
                : null;
            RequestUri = request.RequestUri?.ToString();

            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(
                    ResponseBody,
                    Encoding.UTF8,
                    "application/json")
            };
        }
    }
}
