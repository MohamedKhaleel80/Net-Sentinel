using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Options;
using NetSentinel.API.Models.Settings;

namespace NetSentinel.API.Services.Assistant;

public sealed class OllamaAssistantProvider : IAssistantProvider
{
    private readonly HttpClient _http;
    private readonly AssistantOptions _options;

    public OllamaAssistantProvider(
        IHttpClientFactory httpClientFactory,
        IOptions<AssistantOptions> options)
    {
        _options = options.Value;
        _http = httpClientFactory.CreateClient("assistant");
        _http.Timeout = TimeSpan.FromSeconds(Math.Max(10, _options.TimeoutSeconds));
    }

    public string Name => "Ollama";

    public string Model => _options.Ollama.Model;

    public bool IsConfigured =>
        _options.Ollama.Enabled &&
        !string.IsNullOrWhiteSpace(_options.Ollama.BaseUrl);

    public string? ConfigurationIssue => IsConfigured
        ? null
        : "Ollama is selected but Assistant:Ollama:Enabled is false.";

    public async Task<AssistantProviderReply> CompleteAsync(
        AssistantProviderRequest request,
        CancellationToken cancellationToken)
    {
        if (!IsConfigured)
        {
            throw new AssistantNotConfiguredException(ConfigurationIssue!);
        }

        var messages = new JsonArray
        {
            new JsonObject
            {
                ["role"] = "system",
                ["content"] = request.SystemPrompt
            }
        };

        foreach (var message in request.Messages)
        {
            switch (message.Role)
            {
                case "assistant":
                    {
                        var item = new JsonObject
                        {
                            ["role"] = "assistant",
                            ["content"] = message.Text ?? string.Empty
                        };
                        var calls = message.ToolCalls ??
                                    Array.Empty<AssistantToolCall>();
                        if (calls.Count > 0)
                        {
                            var toolCalls = new JsonArray();
                            foreach (var call in calls)
                            {
                                toolCalls.Add(new JsonObject
                                {
                                    ["function"] = new JsonObject
                                    {
                                        ["name"] = call.Name,
                                        ["arguments"] =
                                            ArgumentsNode(call.Arguments)
                                    }
                                });
                            }
                            item["tool_calls"] = toolCalls;
                        }
                        messages.Add(item);
                        break;
                    }

                case "tool":
                    messages.Add(new JsonObject
                    {
                        ["role"] = "tool",
                        ["tool_name"] = message.ToolName ?? "tool",
                        ["content"] = message.Text ?? "{}"
                    });
                    break;

                default:
                    messages.Add(new JsonObject
                    {
                        ["role"] = "user",
                        ["content"] = message.Text ?? string.Empty
                    });
                    break;
            }
        }

        var payload = new JsonObject
        {
            ["model"] = Model,
            ["stream"] = false,
            ["messages"] = messages,
            ["options"] = new JsonObject
            {
                ["temperature"] = 0.2
            }
        };

        if (request.Tools.Count > 0)
        {
            var tools = new JsonArray();
            foreach (var tool in request.Tools)
            {
                tools.Add(new JsonObject
                {
                    ["type"] = "function",
                    ["function"] = new JsonObject
                    {
                        ["name"] = tool.Name,
                        ["description"] = tool.Description,
                        ["parameters"] = tool.Parameters.DeepClone()
                    }
                });
            }
            payload["tools"] = tools;
        }

        var baseUrl = _options.Ollama.BaseUrl.TrimEnd('/');
        using var httpRequest = new HttpRequestMessage(
            HttpMethod.Post,
            $"{baseUrl}/api/chat")
        {
            Content = JsonContent.Create(payload)
        };

        HttpResponseMessage response;
        try
        {
            response = await _http.SendAsync(httpRequest, cancellationToken);
        }
        catch (TaskCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new AssistantProviderException(
                "The configured AI provider timed out.");
        }
        catch (HttpRequestException)
        {
            throw new AssistantProviderException(
                "The backend could not reach the configured AI provider.");
        }

        using (response)
        {
            var body = await response.Content.ReadAsStringAsync(cancellationToken);
            if (!response.IsSuccessStatusCode)
            {
                throw new AssistantProviderException(
                    $"The configured AI provider rejected the request. {ProviderError(body)}"
                        .Trim());
            }

            return ParseReply(body);
        }
    }

    private static AssistantProviderReply ParseReply(string body)
    {
        using var document = JsonDocument.Parse(body);
        if (!document.RootElement.TryGetProperty("message", out var message))
        {
            throw new AssistantProviderException(
                "The AI provider returned no answer.");
        }

        var text = message.TryGetProperty("content", out var content)
            ? content.GetString()?.Trim() ?? string.Empty
            : string.Empty;

        var calls = new List<AssistantToolCall>();
        if (message.TryGetProperty("tool_calls", out var toolCalls) &&
            toolCalls.ValueKind == JsonValueKind.Array)
        {
            foreach (var toolCall in toolCalls.EnumerateArray())
            {
                if (!toolCall.TryGetProperty("function", out var function))
                {
                    continue;
                }
                var name = function.TryGetProperty("name", out var nameValue)
                    ? nameValue.GetString()
                    : null;
                if (string.IsNullOrWhiteSpace(name))
                {
                    continue;
                }
                var arguments = function.TryGetProperty(
                    "arguments",
                    out var args)
                    ? args.Clone()
                    : JsonDocument.Parse("{}").RootElement.Clone();
                calls.Add(new AssistantToolCall(name, arguments));
            }
        }

        if (text.Length == 0 && calls.Count == 0)
        {
            throw new AssistantProviderException(
                "The AI provider returned an empty answer.");
        }

        return new AssistantProviderReply(
            text.Length == 0 ? null : text,
            calls);
    }

    private static string ProviderError(string body)
    {
        try
        {
            using var document = JsonDocument.Parse(body);
            if (document.RootElement.TryGetProperty("error", out var error))
            {
                var value = error.ValueKind == JsonValueKind.String
                    ? error.GetString()
                    : error.GetRawText();
                if (!string.IsNullOrWhiteSpace(value))
                {
                    return value.Length <= 300 ? value : value[..300];
                }
            }
        }
        catch (JsonException)
        {
            // Fall through to the generic message.
        }
        return string.Empty;
    }

    private static JsonNode ArgumentsNode(JsonElement arguments)
    {
        if (arguments.ValueKind == JsonValueKind.Object)
        {
            return JsonNode.Parse(arguments.GetRawText()) ?? new JsonObject();
        }
        return new JsonObject();
    }
}
