namespace NetSentinel.API.DTOs.Ids;

public class IdsInterfaceDto
{
    public string Id { get; set; } = string.Empty;

    public string Name { get; set; } = string.Empty;

    public string? Description { get; set; }

    public string? MacAddress { get; set; }

    public string? InterfaceType { get; set; }

    public string? Status { get; set; }

    public long? SpeedBitsPerSecond { get; set; }

    public List<string> IPv4Addresses { get; set; } = new();

    public List<string> IPv6Addresses { get; set; } = new();

    public bool IsUp { get; set; }

    public bool SupportsCapture { get; set; }
}
