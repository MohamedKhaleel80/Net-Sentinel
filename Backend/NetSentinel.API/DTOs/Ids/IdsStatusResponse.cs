namespace NetSentinel.API.DTOs.Ids;

public class IdsStatusResponse
{
    public bool IngestionConfigured { get; set; }

    public bool AnySensorOnline { get; set; }

    public string OverallStatus { get; set; } = "Unknown";

    public string MonitoringMode { get; set; } = "None";

    public string? ActiveSensorId { get; set; }

    public DateTimeOffset? LastEventAtUtc { get; set; }

    public long AlertsLast24Hours { get; set; }

    public int SensorCount { get; set; }

    public int OnlineSensorCount { get; set; }

    public List<SensorResponse> Sensors { get; set; } = new();

    public string Message { get; set; } = string.Empty;

    public DateTimeOffset CheckedAtUtc { get; set; }
}
