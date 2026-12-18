namespace NetSentinel.API.DTOs.Ids;

/// <summary>
/// Normalized alert metadata from an IDS engine. Suricata EVE "alert" objects
/// map directly onto these fields.
/// </summary>
public class IdsAlertDetailDto
{
    public long? Gid { get; set; }

    public long? SignatureId { get; set; }

    public long? Rev { get; set; }

    public string? Signature { get; set; }

    public string? Category { get; set; }

    /// <summary>
    /// Engine-native severity. Suricata uses 1 (high), 2 (medium), 3 (low).
    /// </summary>
    public int? Severity { get; set; }

    public string? Action { get; set; }
}
