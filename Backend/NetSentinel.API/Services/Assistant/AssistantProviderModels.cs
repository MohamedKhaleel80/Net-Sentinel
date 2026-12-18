using System.Text.Json;
using System.Text.Json.Nodes;

namespace NetSentinel.API.Services.Assistant;

public sealed record AssistantToolDefinition(
    string Name,
    string Description,
    JsonObject Parameters);

public sealed record AssistantToolCall(
    string Name,
    JsonElement Arguments,
    string? ThoughtSignature = null);

public sealed record AssistantProviderMessage(
    string Role,
    string? Text = null,
    IReadOnlyList<AssistantToolCall>? ToolCalls = null,
    string? ToolName = null);

public sealed record AssistantProviderRequest(
    string SystemPrompt,
    IReadOnlyList<AssistantProviderMessage> Messages,
    IReadOnlyList<AssistantToolDefinition> Tools);

public sealed record AssistantProviderReply(
    string? Text,
    IReadOnlyList<AssistantToolCall> ToolCalls);

public interface IAssistantProvider
{
    string Name { get; }

    string Model { get; }

    bool IsConfigured { get; }

    string? ConfigurationIssue { get; }

    Task<AssistantProviderReply> CompleteAsync(
        AssistantProviderRequest request,
        CancellationToken cancellationToken);
}

public sealed class AssistantProviderException : Exception
{
    public AssistantProviderException(string message)
        : base(message)
    {
    }
}

public sealed class AssistantNotConfiguredException : Exception
{
    public AssistantNotConfiguredException(string message)
        : base(message)
    {
    }
}

public sealed class AssistantValidationException : Exception
{
    public AssistantValidationException(string message)
        : base(message)
    {
    }
}
