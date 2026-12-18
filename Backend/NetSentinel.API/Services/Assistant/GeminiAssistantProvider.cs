using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Options;
using NetSentinel.API.Models.Settings;

namespace NetSentinel.API.Services.Assistant;

public sealed class GeminiAssistantProvider : IAssistantProvider
{
    private readonly HttpClient _http;
    private readonly AssistantOptions _options;

    public GeminiAssistantProvider(
        IHttpClientFactory httpClientFactory,
        IOptions<AssistantOptions> options)
    {
        _options = options.Value;
        _http = httpClientFactory.CreateClient("assistant");
        _http.Timeout = TimeSpan.FromSeconds(Math.Max(10, _options.TimeoutSeconds));
    }

    public string Name => "Gemini";

    public string Model => _options.Gemini.Model;

    public bool IsConfigured =>
        !string.IsNullOrWhiteSpace(_options.Gemini.ApiKey);

    public string? ConfigurationIssue => IsConfigured
        ? null
        : "Gemini is selected but Assistant:Gemini:ApiKey is not configured.";

    public async Task<AssistantProviderReply> CompleteAsync(
        AssistantProviderRequest request,
        CancellationToken cancellationToken)
    {
        if (!IsConfigured)
        {
            throw new AssistantNotConfiguredException(ConfigurationIssue!);
        }

        var contents = new JsonArray();

        foreach (var message in request.Messages)
        {
            switch (message.Role)
            {
                case "assistant":
                    {
                        var parts = new JsonArray();
                        if (!string.IsNullOrWhiteSpace(message.Text))
                        {
                            parts.Add(new JsonObject
                            {
                                ["text"] = message.Text
                            });
                        }

                        foreach (var call in message.ToolCalls ??
                                     Array.Empty<AssistantToolCall>())
                        {
                            var functionPart = new JsonObject
                            {
                                ["functionCall"] = new JsonObject
                                {
                                    ["name"] = call.Name,
                                    ["args"] = ArgumentsNode(call.Arguments)
                                }
                            };

                            // Gemini 3 requires the thought signature returned
                            // with a function call to be echoed when the call is
                            // replayed in the conversation history.
                            if (!string.IsNullOrWhiteSpace(call.ThoughtSignature))
                            {
                                functionPart["thoughtSignature"] =
                                    call.ThoughtSignature;
                            }

                            parts.Add(functionPart);
                        }

                        contents.Add(new JsonObject
                        {
                            ["role"] = "model",
                            ["parts"] = parts
                        });
                        break;
                    }

                case "tool":
                    contents.Add(new JsonObject
                    {
                        ["role"] = "user",
                        ["parts"] = new JsonArray
                        {
                            new JsonObject
                            {
                                ["functionResponse"] = new JsonObject
                                {
                                    ["name"] = message.ToolName ?? "tool",
                                    ["response"] = new JsonObject
                                    {
                                        ["result"] = ParseNode(message.Text)
                                    }
                                }
                            }
                        }
                    });
                    break;

                default:
                    contents.Add(new JsonObject
                    {
                        ["role"] = "user",
                        ["parts"] = new JsonArray
                        {
                            new JsonObject
                            {
                                ["text"] = message.Text ?? string.Empty
                            }
                        }
                    });
                    break;
            }
        }

        var declarations = new JsonArray();
        foreach (var tool in request.Tools)
        {
            declarations.Add(new JsonObject
            {
                ["name"] = tool.Name,
                ["description"] = tool.Description,
                ["parameters"] = GeminiParameters(tool.Parameters)
            });
        }

        var payload = new JsonObject
        {
            ["systemInstruction"] = new JsonObject
            {
                ["parts"] = new JsonArray
                {
                    new JsonObject { ["text"] = request.SystemPrompt }
                }
            },
            ["contents"] = contents,
            ["tools"] = new JsonArray
            {
                new JsonObject { ["functionDeclarations"] = declarations }
            },
            ["generationConfig"] = new JsonObject
            {
                ["temperature"] = 0.2,
                ["maxOutputTokens"] = 1400
            }
        };

        var baseUrl = _options.Gemini.BaseUrl.TrimEnd('/');
        var uri =
            $"{baseUrl}/models/{Uri.EscapeDataString(Model)}:generateContent";

        using var httpRequest = new HttpRequestMessage(HttpMethod.Post, uri)
        {
            Content = JsonContent.Create(payload)
        };
        httpRequest.Headers.Add("x-goog-api-key", _options.Gemini.ApiKey);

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

    private static JsonNode GeminiParameters(JsonObject parameters)
    {
        // Gemini's function-declaration schema is a strict OpenAPI subset and
        // rejects keys such as additionalProperties. Strip unsupported keys
        // from a clone so the shared tool definitions stay provider-neutral.
        var clone = parameters.DeepClone();
        RemoveUnsupportedSchemaKeys(clone);
        return clone;
    }

    private static void RemoveUnsupportedSchemaKeys(JsonNode? node)
    {
        if (node is JsonObject obj)
        {
            obj.Remove("additionalProperties");
            obj.Remove("$schema");
            obj.Remove("$id");
            foreach (var property in obj)
            {
                RemoveUnsupportedSchemaKeys(property.Value);
            }
        }
        else if (node is JsonArray array)
        {
            foreach (var item in array)
            {
                RemoveUnsupportedSchemaKeys(item);
            }
        }
    }

    private static AssistantProviderReply ParseReply(string body)
    {
        using var document = JsonDocument.Parse(body);
        var root = document.RootElement;

        if (!root.TryGetProperty("candidates", out var candidates) ||
            candidates.ValueKind != JsonValueKind.Array ||
            candidates.GetArrayLength() == 0)
        {
            if (root.TryGetProperty("promptFeedback", out var feedback) &&
                feedback.TryGetProperty("blockReason", out var reason))
            {
                throw new AssistantProviderException(
                    $"The AI provider blocked the request ({reason.GetString()}).");
            }
            throw new AssistantProviderException(
                "The AI provider returned no answer.");
        }

        var candidate = candidates[0];
        if (candidate.TryGetProperty("finishReason", out var finish) &&
            string.Equals(
                finish.GetString(),
                "SAFETY",
                StringComparison.OrdinalIgnoreCase))
        {
            throw new AssistantProviderException(
                "The AI provider stopped the answer for safety reasons.");
        }

        var text = new StringBuilder();
        var calls = new List<AssistantToolCall>();

        if (candidate.TryGetProperty("content", out var content) &&
            content.TryGetProperty("parts", out var parts) &&
            parts.ValueKind == JsonValueKind.Array)
        {
            foreach (var part in parts.EnumerateArray())
            {
                if (part.TryGetProperty("text", out var textPart))
                {
                    text.Append(textPart.GetString());
                }

                if (part.TryGetProperty("functionCall", out var functionCall) &&
                    functionCall.TryGetProperty("name", out var name))
                {
                    var arguments = functionCall.TryGetProperty(
                        "args",
                        out var args)
                        ? args.Clone()
                        : JsonDocument.Parse("{}").RootElement.Clone();
                    var signature = part.TryGetProperty(
                            "thoughtSignature",
                            out var signatureValue) &&
                        signatureValue.ValueKind == JsonValueKind.String
                        ? signatureValue.GetString()
                        : null;
                    calls.Add(
                        new AssistantToolCall(
                            name.GetString() ?? string.Empty,
                            arguments,
                            signature));
                }
            }
        }

        var finalText = text.ToString().Trim();
        if (finalText.Length == 0 && calls.Count == 0)
        {
            throw new AssistantProviderException(
                "The AI provider returned an empty answer.");
        }

        return new AssistantProviderReply(
            finalText.Length == 0 ? null : finalText,
            calls);
    }

    private static string ProviderError(string body)
    {
        try
        {
            using var document = JsonDocument.Parse(body);
            if (document.RootElement.TryGetProperty("error", out var error) &&
                error.TryGetProperty("message", out var message))
            {
                var value = message.GetString();
                if (!string.IsNullOrWhiteSpace(value))
                {
                    return value.Length <= 300 ? value : value[..300];
                }
            }
        }
        catch (JsonException)
        {
            // Fall through to the status-only message.
        }
        return string.Empty;
    }

    private static JsonNode ParseNode(string? json)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return new JsonObject();
        }
        try
        {
            return JsonNode.Parse(json) ?? new JsonObject();
        }
        catch (JsonException)
        {
            return new JsonObject { ["content"] = json };
        }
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
