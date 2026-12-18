namespace NetSentinel.API.DTOs.Ids;

public class IdsHeartbeatResponse
{
    public DateTimeOffset ServerTimeUtc { get; set; }

    public bool RemoteControlEnabled { get; set; }

    /// <summary>
    /// Operator-selected interface. The Agent must verify that this identifier
    /// exists in its own current interface list before restarting capture.
    /// </summary>
    public string? DesiredInterfaceId { get; set; }

    public string Message { get; set; } = string.Empty;
}
