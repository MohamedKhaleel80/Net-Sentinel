namespace NetSentinel.API.DTOs.BlockedIps;

public class BlockedIpResponse
{
    public int Id { get; set; }
    public string IpAddress { get; set; } = string.Empty;
    public int IncidentId { get; set; }
    public string Status { get; set; } = string.Empty;
    public string? Reason { get; set; }
    public DateTimeOffset? BlockedAt { get; set; }
    public DateTimeOffset? UnblockedAt { get; set; }
    public int? RequestedByUserId { get; set; }
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>
    /// True only when the persisted status reflects a successful OS firewall
    /// operation (verified at block time, or verified absent for an unblock).
    /// </summary>
    public bool EnforcementVerified { get; set; }

    public string? EnforcementMessage { get; set; }

    public string? EnforcementRule { get; set; }

    public string EnforcementState { get; set; } = "Unknown";

    /// <summary>
    /// Last audit action for this record, for example BlockIp,
    /// BlockIpFailed, UnblockIp, or UnblockIpFailed.
    /// </summary>
    public string? LastEnforcementAction { get; set; }

    /// <summary>
    /// OS firewall outcome parsed from the last audit entry when available.
    /// </summary>
    public string? LastEnforcementOutcome { get; set; }

    public DateTimeOffset? LastEnforcementAtUtc { get; set; }

    /// <summary>
    /// Timestamp of the last verified active or verified removal operation.
    /// Null when no verified enforcement can be claimed.
    /// </summary>
    public DateTimeOffset? VerifiedAtUtc { get; set; }
}
