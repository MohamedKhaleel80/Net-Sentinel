namespace NetSentinel.API.Models.Settings;

/// <summary>
/// Configuration for the trusted developer-account promotion path. The email
/// is only used by backend provisioning and the Admin-only promotion endpoint.
/// Flutter never receives or evaluates this value.
/// </summary>
public sealed class DeveloperAccessOptions
{
    public string? Email { get; set; }

    /// <summary>
    /// Optional startup bootstrap. Disabled by default; when enabled, only the
    /// exact configured account is granted the Developer role. No account is
    /// ever created and no Administrator role is assigned.
    /// </summary>
    public bool ProvisionOnStartup { get; set; }
}
