namespace NetSentinel.API.Models.Settings;

public class IdsSettings
{
    /// <summary>
    /// Shared secret used by NetSentinel.WindowsAgent installations. Supplied
    /// through user secrets or environment variables, never committed.
    /// </summary>
    public string ApiKey { get; set; } = string.Empty;

    /// <summary>
    /// A sensor with no heartbeat inside this window is reported as offline
    /// even if its last reported status said Running.
    /// </summary>
    public int HeartbeatTimeoutSeconds { get; set; } = 90;

    public int MaxBatchSize { get; set; } = 500;

    public int MaxRawEventLength { get; set; } = 65536;

    /// <summary>
    /// Remote interface selection is opt-in. It never turns operator input
    /// into a command: the Agent only accepts identifiers it enumerated.
    /// </summary>
    public bool AllowRemoteInterfaceSelection { get; set; } = true;
}
