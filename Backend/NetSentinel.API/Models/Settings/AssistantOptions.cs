namespace NetSentinel.API.Models.Settings;

public sealed class AssistantOptions
{
    /// <summary>Auto, Gemini, Ollama, or Disabled. Auto prefers Gemini.</summary>
    public string Provider { get; set; } = "Auto";

    public GeminiAssistantOptions Gemini { get; set; } = new();

    public OllamaAssistantOptions Ollama { get; set; } = new();

    public int TimeoutSeconds { get; set; } = 60;

    public int MaxQuestionLength { get; set; } = 2000;

    public int MaxHistoryMessages { get; set; } = 8;

    public int MaxToolRounds { get; set; } = 6;
}

public sealed class GeminiAssistantOptions
{
    public string ApiKey { get; set; } = string.Empty;

    public string Model { get; set; } = "gemini-3.5-flash-lite";

    public string BaseUrl { get; set; } =
        "https://generativelanguage.googleapis.com/v1beta";
}

public sealed class OllamaAssistantOptions
{
    public bool Enabled { get; set; }

    public string BaseUrl { get; set; } = "http://127.0.0.1:11434";

    public string Model { get; set; } = "llama3.1";
}
