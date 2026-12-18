namespace NetSentinel.API.DTOs.Ids;

public class IdsInterfaceSelectionRequest
{
    /// <summary>
    /// Identifier previously reported by the Agent in a heartbeat.
    /// </summary>
    public string InterfaceId { get; set; } = string.Empty;
}
