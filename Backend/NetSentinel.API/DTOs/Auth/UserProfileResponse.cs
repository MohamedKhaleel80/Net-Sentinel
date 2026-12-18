namespace NetSentinel.API.DTOs.Auth;

public sealed class UserProfileResponse
{
    public int Id { get; set; }

    public string DisplayName { get; set; } = string.Empty;

    public string Email { get; set; } = string.Empty;

    public IReadOnlyList<string> Roles { get; set; } = Array.Empty<string>();

    public DateTimeOffset CreatedAt { get; set; }
}
