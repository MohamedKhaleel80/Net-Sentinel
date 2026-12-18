using System.Text;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Options;
using NetSentinel.API.DTOs.Assistant;
using NetSentinel.API.Models.Settings;

namespace NetSentinel.API.Services.Assistant;

public interface IAssistantService
{
    AssistantCapabilitiesResponse GetCapabilities();

    Task<AssistantChatResponse> AskAsync(
        AssistantChatRequest request,
        int? userId,
        CancellationToken cancellationToken = default);
}

public sealed class AssistantService : IAssistantService
{
    private const string DataNotice =
        "The assistant reads only monitoring data your account may already view. " +
        "It cannot capture packets, read raw PCAP, change firewall rules, block " +
        "addresses, run commands, or query the database directly.";

    private readonly AssistantOptions _options;
    private readonly IReadOnlyList<IAssistantProvider> _providers;
    private readonly IReadOnlyDictionary<string, IAssistantTool> _tools;
    private readonly ILogger<AssistantService> _logger;

    public AssistantService(
        IOptions<AssistantOptions> options,
        IEnumerable<IAssistantProvider> providers,
        IEnumerable<IAssistantTool> tools,
        ILogger<AssistantService> logger)
    {
        _options = options.Value;
        _providers = providers.ToList();
        _tools = tools.ToDictionary(tool => tool.Name, StringComparer.Ordinal);
        _logger = logger;
    }

    public AssistantCapabilitiesResponse GetCapabilities()
    {
        var provider = SelectProvider(out var message);
        return new AssistantCapabilitiesResponse
        {
            Configured = provider is { IsConfigured: true },
            Provider = provider?.Name,
            Model = provider?.Model,
            Message = message,
            Tools = _tools.Keys.OrderBy(name => name).ToList(),
            DataNotice = DataNotice,
            MaxQuestionLength = Math.Clamp(_options.MaxQuestionLength, 100, 8000)
        };
    }

    public async Task<AssistantChatResponse> AskAsync(
        AssistantChatRequest request,
        int? userId,
        CancellationToken cancellationToken = default)
    {
        var question = request.Message?.Trim();
        var maxQuestion = Math.Clamp(_options.MaxQuestionLength, 100, 8000);

        if (string.IsNullOrWhiteSpace(question))
        {
            throw new AssistantValidationException(
                "Enter a question for the assistant.");
        }

        if (question.Length > maxQuestion)
        {
            throw new AssistantValidationException(
                $"Questions are limited to {maxQuestion} characters.");
        }

        var provider = SelectProvider(out var setupMessage);
        if (provider == null || !provider.IsConfigured)
        {
            throw new AssistantNotConfiguredException(setupMessage);
        }

        var messages = new List<AssistantProviderMessage>();
        var history = request.History ?? new List<AssistantChatTurn>();
        var maxHistory = Math.Clamp(_options.MaxHistoryMessages, 0, 20);
        foreach (var turn in history.TakeLast(maxHistory))
        {
            var role = turn.Role?.Trim().ToLowerInvariant();
            var content = turn.Content?.Trim();
            if (role is not ("user" or "assistant") ||
                string.IsNullOrWhiteSpace(content))
            {
                continue;
            }
            messages.Add(
                new AssistantProviderMessage(
                    role,
                    content.Length <= maxQuestion
                        ? content
                        : content[..maxQuestion]));
        }

        messages.Add(new AssistantProviderMessage("user", question));

        var definitions = _tools.Values
            .Select(tool => new AssistantToolDefinition(
                tool.Name,
                tool.Description,
                tool.Parameters))
            .OrderBy(tool => tool.Name)
            .ToList();

        var systemPrompt = BuildSystemPrompt();
        var usedTools = new List<string>();
        var toolCallBudget = 12;
        var maxRounds = Math.Clamp(_options.MaxToolRounds, 1, 10);

        for (var round = 0; round < maxRounds; round++)
        {
            var reply = await provider.CompleteAsync(
                new AssistantProviderRequest(
                    systemPrompt,
                    messages,
                    definitions),
                cancellationToken);

            var calls = reply.ToolCalls ?? Array.Empty<AssistantToolCall>();
            if (calls.Count == 0)
            {
                if (string.IsNullOrWhiteSpace(reply.Text))
                {
                    throw new AssistantProviderException(
                        "The AI provider returned an empty answer.");
                }

                return new AssistantChatResponse
                {
                    Answer = reply.Text.Trim(),
                    Provider = provider.Name,
                    Model = provider.Model,
                    ToolsUsed = usedTools
                        .Distinct(StringComparer.Ordinal)
                        .ToList(),
                    AnsweredAtUtc = DateTimeOffset.UtcNow
                };
            }

            messages.Add(
                new AssistantProviderMessage(
                    "assistant",
                    reply.Text,
                    calls));

            foreach (var call in calls)
            {
                JsonNode result;
                if (toolCallBudget-- <= 0)
                {
                    result = ToolJson.Error(
                        "The read-only tool budget for this answer was exhausted.");
                }
                else if (!_tools.TryGetValue(call.Name, out var tool))
                {
                    result = ToolJson.Error(
                        "That tool is not available to the assistant.");
                }
                else
                {
                    usedTools.Add(tool.Name);
                    result = await RunToolAsync(
                        tool,
                        call.Arguments,
                        userId,
                        cancellationToken);
                }

                messages.Add(
                    new AssistantProviderMessage(
                        "tool",
                        result.ToJsonString(),
                        ToolName: call.Name));
            }
        }

        throw new AssistantProviderException(
            "The assistant used too many tool rounds without a final answer.");
    }

    private async Task<JsonNode> RunToolAsync(
        IAssistantTool tool,
        System.Text.Json.JsonElement arguments,
        int? userId,
        CancellationToken cancellationToken)
    {
        try
        {
            return await tool.ExecuteAsync(
                arguments,
                new AssistantToolContext(userId),
                cancellationToken);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception exception)
        {
            _logger.LogWarning(
                exception,
                "Assistant read-only tool {Tool} failed.",
                tool.Name);
            return ToolJson.Error(
                "The read-only data source could not complete this request.");
        }
    }

    private IAssistantProvider? SelectProvider(out string message)
    {
        var selection =
            string.IsNullOrWhiteSpace(_options.Provider)
                ? "Auto"
                : _options.Provider.Trim();

        IAssistantProvider? Find(string name) =>
            _providers.FirstOrDefault(provider =>
                string.Equals(
                    provider.Name,
                    name,
                    StringComparison.OrdinalIgnoreCase));

        if (string.Equals(selection, "Disabled", StringComparison.OrdinalIgnoreCase))
        {
            message =
                "The AI assistant is disabled in the backend configuration.";
            return null;
        }

        if (string.Equals(selection, "Gemini", StringComparison.OrdinalIgnoreCase))
        {
            var gemini = Find("Gemini");
            message = gemini is { IsConfigured: true }
                ? ReadyMessage(gemini)
                : gemini?.ConfigurationIssue ??
                  "Gemini is selected but is not configured.";
            return gemini;
        }

        if (string.Equals(selection, "Ollama", StringComparison.OrdinalIgnoreCase))
        {
            var ollama = Find("Ollama");
            message = ollama is { IsConfigured: true }
                ? ReadyMessage(ollama)
                : ollama?.ConfigurationIssue ??
                  "Ollama is selected but is not configured.";
            return ollama;
        }

        // Auto: Gemini is preferred, then a locally enabled Ollama.
        var preferred = Find("Gemini");
        if (preferred is { IsConfigured: true })
        {
            message = ReadyMessage(preferred);
            return preferred;
        }

        var local = Find("Ollama");
        if (local is { IsConfigured: true })
        {
            message = ReadyMessage(local);
            return local;
        }

        message =
            "The AI assistant is not configured. Add a Gemini API key or enable Ollama in the backend configuration.";
        return null;
    }

    private static string ReadyMessage(IAssistantProvider provider) =>
        $"AI assistant ready via {provider.Name} ({provider.Model}). Answers use read-only monitoring tools.";

    private string BuildSystemPrompt()
    {
        var builder = new StringBuilder();
        builder.AppendLine(
            "You are the NetSentinel security assistant inside an authorized network-monitoring product.");
        builder.AppendLine(
            "Use the provided read-only tools for every current fact about sensors, alerts, traffic, devices, captures, or offline analysis. Never invent hosts, flows, alerts, counts, timestamps, or analysis results.");
        builder.AppendLine(
            "If a tool returns no data, an error, or an empty list, state that plainly instead of filling the gap.");
        builder.AppendLine(
            "Offline PCAP analysis is separate from live IDS alerts and is never inserted into the live alert pipeline or topology. Keep that distinction explicit.");
        builder.AppendLine(
            "NetSentinel is detection-only. You cannot block addresses, modify a firewall, run scans, start or stop captures, execute commands, read raw PCAP or packet payloads, or query SQL/files directly. Never claim you did any of those.");
        builder.AppendLine(
            "Do not ask for or reveal API keys, passwords, tokens, secrets, raw packet payloads, or unredacted capture data.");
        builder.AppendLine(
            "Cite the concrete tool-derived evidence (counts, times, addresses, signatures) that supports your answer. Mark uncertainty and data staleness when visible.");
        builder.AppendLine(
            "Reply in the same language as the user's question. Be concise and operational; use short sections or bullets when helpful.");
        builder.Append(
            "Current UTC time: " +
            DateTimeOffset.UtcNow.ToString("u") +
            ".");
        return builder.ToString();
    }
}
