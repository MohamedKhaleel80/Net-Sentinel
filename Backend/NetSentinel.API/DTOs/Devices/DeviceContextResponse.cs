using NetSentinel.API.DTOs.Alerts;
using NetSentinel.API.DTOs.Devices;

namespace NetSentinel.API.DTOs.Devices;

public class DeviceContextResponse
{
    public DeviceResponse Device { get; set; } = null!;

    /// <summary>
    /// An active ntopng observation matched by exact IP address. Null when
    /// ntopng did not report that address or could not be queried.
    /// </summary>
    public NtopngHostObservation? ActiveHost { get; set; }

    public bool TrafficAvailable { get; set; }

    public string? TrafficMessage { get; set; }

    public string MatchMethod { get; set; } = "No exact IP match";

    public int AlertCount { get; set; }

    public int IncidentCount { get; set; }

    public DateTimeOffset? LastAlertAt { get; set; }

    public List<AlertResponse> RecentAlerts { get; set; } = new();

    public DateTimeOffset GeneratedAtUtc { get; set; }
}

public class NtopngHostObservation
{
    public string? IpAddress { get; set; }

    public string? MacAddress { get; set; }

    public string? Hostname { get; set; }

    public long? ReceivedBytes { get; set; }

    public long? TransmittedBytes { get; set; }

    public long? TotalBytes { get; set; }

    public DateTimeOffset? LastSeenUtc { get; set; }
}
