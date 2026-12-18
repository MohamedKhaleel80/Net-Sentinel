using System.ComponentModel.DataAnnotations;

namespace NetSentinel.API.DTOs.Auth;

public sealed class UpdateProfileRequest
{
    [Required]
    [MaxLength(100)]
    public string DisplayName { get; set; } = string.Empty;
}
