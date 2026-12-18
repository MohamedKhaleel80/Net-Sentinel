namespace NetSentinel.API.DTOs.Ids;

public class IdsEventBatchRequest
{
    public string SensorId { get; set; } = string.Empty;

    public string? AgentVersion { get; set; }

    public string? Engine { get; set; }

    public string? EngineVersion { get; set; }

    public List<IdsEventDto> Events { get; set; } = new();
}
