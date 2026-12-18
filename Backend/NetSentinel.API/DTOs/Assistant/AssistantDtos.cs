namespace NetSentinel.API.DTOs.Assistant;

public sealed class AssistantCapabilitiesResponse
{
    public bool Configured { get; set; }

    public string? Provider { get; set; }

    public string? Model { get; set; }

    public string Message { get; set; } = string.Empty;

    public List<string> Tools { get; set; } = new();

    public string DataNotice { get; set; } = string.Empty;

    public int MaxQuestionLength { get; set; }
}

public sealed class AssistantChatRequest
{
    public string Message { get; set; } = string.Empty;

    public List<AssistantChatTurn>? History { get; set; }
}

public sealed class AssistantChatTurn
{
    public string Role { get; set; } = "user";

    public string Content { get; set; } = string.Empty;
}

public sealed class AssistantChatResponse
{
    public string Answer { get; set; } = string.Empty;

    public string Provider { get; set; } = string.Empty;

    public string Model { get; set; } = string.Empty;

    public List<string> ToolsUsed { get; set; } = new();

    public DateTimeOffset AnsweredAtUtc { get; set; } = DateTimeOffset.UtcNow;
}
