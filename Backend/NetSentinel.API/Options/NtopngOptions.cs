using Microsoft.Extensions.Options;

namespace NetSentinel.Ntopng.Options;

/// <summary>Bound from configuration section "Ntopng" (env vars: Ntopng__BaseUrl, ...).</summary>
public sealed class NtopngOptions
{
    public const string SectionName = "Ntopng";

    /// <summary>Example: http://127.0.0.1:3000 (configurable; not guaranteed for every environment).</summary>
    public string BaseUrl { get; set; } = "http://127.0.0.1:3000";
    public string Username { get; set; } = string.Empty;
    public string Password { get; set; } = string.Empty;

    /// <summary>ntopng interface id ("ifid"). No default on purpose: -1 = not configured. See README for discovery.</summary>
    public int InterfaceId { get; set; } = -1;

    public int TimeoutSeconds { get; set; } = 15;
    public int DefaultPageSize { get; set; } = 50;
    public int MaxPageSize { get; set; } = 200;
}

public sealed class NtopngOptionsValidator : IValidateOptions<NtopngOptions>
{
    public ValidateOptionsResult Validate(string? name, NtopngOptions o)
    {
        var errors = new List<string>();
        if (!Uri.TryCreate(o.BaseUrl, UriKind.Absolute, out var uri) ||
            (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
            errors.Add("Ntopng:BaseUrl must be an absolute http(s) URL.");
        if (string.IsNullOrWhiteSpace(o.Username)) errors.Add("Ntopng:Username is required.");
        if (string.IsNullOrWhiteSpace(o.Password)) errors.Add("Ntopng:Password is required.");
        if (o.InterfaceId < 0) errors.Add("Ntopng:InterfaceId must be set explicitly (>= 0). See README.");
        if (o.TimeoutSeconds is < 1 or > 300) errors.Add("Ntopng:TimeoutSeconds must be 1-300.");
        if (o.DefaultPageSize < 1) errors.Add("Ntopng:DefaultPageSize must be >= 1.");
        if (o.MaxPageSize < o.DefaultPageSize) errors.Add("Ntopng:MaxPageSize must be >= DefaultPageSize.");
        return errors.Count == 0 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(errors);
    }
}
