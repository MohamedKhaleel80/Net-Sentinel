using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using NetSentinel.API.Data;
using NetSentinel.API.DTOs.Auth;
using NetSentinel.API.Models.Identity;
using NetSentinel.API.Models.Settings;
using NetSentinel.API.Services;
using NetSentinel.API.Services.Interfaces;

namespace NetSentinel.API.Controllers;

[ApiController]
[Route("api/[controller]")]
[Authorize]
public class UsersController : ControllerBase
{
    private readonly UserManager<ApplicationUser> _userManager;
    private readonly NetSentinelDbContext _dbContext;
    private readonly IAuditLogService _auditLogService;
    private readonly IOptions<DeveloperAccessOptions> _developerAccess;
    private readonly ILogger<UsersController> _logger;

    public UsersController(
        UserManager<ApplicationUser> userManager,
        NetSentinelDbContext dbContext,
        IAuditLogService auditLogService,
        IOptions<DeveloperAccessOptions> developerAccess,
        ILogger<UsersController> logger)
    {
        _userManager = userManager;
        _dbContext = dbContext;
        _auditLogService = auditLogService;
        _developerAccess = developerAccess;
        _logger = logger;
    }

    [HttpGet]
    [Authorize(Roles = "Admin")]
    public async Task<IActionResult> GetUsers()
    {
        var users = await _userManager.Users
            .Where(u => u.IsActive)
            .OrderBy(u => u.DisplayName ?? u.Email)
            .Select(u => new
            {
                u.Id,
                DisplayName = u.DisplayName ?? u.Email,
                u.Email,
                u.IsActive,
                u.CreatedAt
            })
            .ToListAsync();

        return Ok(users);
    }

    [HttpGet("me")]
    public async Task<IActionResult> GetCurrentUser()
    {
        var user = await GetAuthenticatedUserAsync();
        if (user == null)
        {
            return Unauthorized();
        }

        return Ok(await BuildProfileAsync(user));
    }

    /// <summary>
    /// Updates only the authenticated user's display name. Role, email, and
    /// activation fields are never accepted from the client.
    /// </summary>
    [HttpPut("me")]
    public async Task<IActionResult> UpdateCurrentUser(
        [FromBody] UpdateProfileRequest request)
    {
        var user = await GetAuthenticatedUserAsync();
        if (user == null)
        {
            return Unauthorized();
        }

        var displayName = request.DisplayName?.Trim() ?? string.Empty;
        if (string.IsNullOrWhiteSpace(displayName))
        {
            return ValidationProblem(new ValidationProblemDetails(
                new Dictionary<string, string[]>
                {
                    ["displayName"] = ["Display name is required."]
                }));
        }

        if (displayName.Length > 100)
        {
            return ValidationProblem(new ValidationProblemDetails(
                new Dictionary<string, string[]>
                {
                    ["displayName"] =
                        ["Display name must be 100 characters or fewer."]
                }));
        }

        user.DisplayName = displayName;
        user.UpdatedAt = DateTimeOffset.UtcNow;

        var result = await _userManager.UpdateAsync(user);
        if (!result.Succeeded)
        {
            _logger.LogWarning(
                "Profile update failed for user {UserId}: {Errors}",
                user.Id,
                string.Join("; ", result.Errors.Select(error => error.Description)));

            return ValidationProblem(new ValidationProblemDetails(
                new Dictionary<string, string[]>
                {
                    ["profile"] =
                        ["The profile could not be updated. Please try again."]
                }));
        }

        await LogAuditSafelyAsync(
            user.Id,
            "profile_updated",
            "Display name updated by the account owner.");

        return Ok(await BuildProfileAsync(user));
    }

    /// <summary>
    /// Changes the authenticated user's password through ASP.NET Core
    /// Identity and revokes every active refresh token, forcing a fresh
    /// sign-in with the new password on all devices.
    /// </summary>
    [HttpPost("me/password")]
    public async Task<IActionResult> ChangePassword(
        [FromBody] ChangePasswordRequest request)
    {
        var user = await GetAuthenticatedUserAsync();
        if (user == null)
        {
            return Unauthorized();
        }

        var result = await _userManager.ChangePasswordAsync(
            user,
            request.CurrentPassword,
            request.NewPassword);

        if (!result.Succeeded)
        {
            if (result.Errors.Any(
                error => error.Code == "PasswordMismatch"))
            {
                return ValidationProblem(new ValidationProblemDetails(
                    new Dictionary<string, string[]>
                    {
                        ["currentPassword"] =
                            ["The current password is incorrect."]
                    }));
            }

            return ValidationProblem(new ValidationProblemDetails(
                new Dictionary<string, string[]>
                {
                    ["newPassword"] = result.Errors
                        .Select(error => error.Description)
                        .ToArray()
                }));
        }

        var activeTokens = await _dbContext.RefreshTokens
            .Where(token =>
                token.UserId == user.Id &&
                token.RevokedAt == null)
            .ToListAsync();

        if (activeTokens.Count > 0)
        {
            var revokedAt = DateTimeOffset.UtcNow;
            foreach (var token in activeTokens)
            {
                token.RevokedAt = revokedAt;
            }

            await _dbContext.SaveChangesAsync();
        }

        await LogAuditSafelyAsync(
            user.Id,
            "password_changed",
            "Password changed by the account owner. Refresh tokens revoked.");

        return NoContent();
    }

    private async Task<ApplicationUser?> GetAuthenticatedUserAsync()
    {
        var userId = User.FindFirstValue(ClaimTypes.NameIdentifier);
        if (string.IsNullOrEmpty(userId) || !int.TryParse(userId, out var id))
        {
            return null;
        }

        return await _userManager.FindByIdAsync(id.ToString());
    }

    private async Task<UserProfileResponse> BuildProfileAsync(
        ApplicationUser user)
    {
        var roles = await _userManager.GetRolesAsync(user);

        return new UserProfileResponse
        {
            Id = user.Id,
            DisplayName = user.DisplayName ?? user.Email ?? string.Empty,
            Email = user.Email ?? string.Empty,
            Roles = roles.ToArray(),
            CreatedAt = user.CreatedAt
        };
    }

    private async Task LogAuditSafelyAsync(
        int userId,
        string action,
        string description)
    {
        try
        {
            await _auditLogService.LogAsync(
                userId,
                action,
                "User",
                userId.ToString(),
                description,
                HttpContext.Connection.RemoteIpAddress?.ToString());
        }
        catch (Exception ex)
        {
            _logger.LogWarning(
                ex,
                "Audit entry could not be written for action {Action}. UserId={UserId}.",
                action,
                userId);
        }
    }

    /// <summary>
    /// Administrator-only promotion to the separate Developer role. The target
    /// must be the single configured developer account. Viewer,
    /// SecurityAnalyst, and Admin roles are left untouched, and public
    /// registration never reaches this endpoint.
    /// </summary>
    [HttpPost("{id:int}/developer-role")]
    [Authorize(Roles = "Admin")]
    public async Task<IActionResult> GrantDeveloperRole(int id)
    {
        var configuredEmail = _developerAccess.Value.Email?.Trim();
        if (string.IsNullOrWhiteSpace(configuredEmail))
        {
            return BadRequest(new
            {
                message = "Developer access is not configured on this server."
            });
        }

        var user = await _userManager.FindByIdAsync(id.ToString());
        if (user == null)
        {
            return NotFound();
        }

        if (!user.IsActive)
        {
            return BadRequest(new
            {
                message = "Developer access cannot be granted to an inactive account."
            });
        }

        if (!string.Equals(
            user.Email,
            configuredEmail,
            StringComparison.OrdinalIgnoreCase))
        {
            return Forbid();
        }

        var roles = await _userManager.GetRolesAsync(user);
        if (roles.Contains(
            DeveloperAccountProvisioner.DeveloperRole,
            StringComparer.Ordinal))
        {
            return Ok(new { user.Id, Roles = roles });
        }

        var result = await _userManager.AddToRoleAsync(
            user,
            DeveloperAccountProvisioner.DeveloperRole);

        if (!result.Succeeded)
        {
            return BadRequest(new
            {
                message = "The Developer role could not be granted.",
                errors = result.Errors.Select(error => error.Description)
            });
        }

        roles = await _userManager.GetRolesAsync(user);

        try
        {
            var callerId = int.TryParse(
                User.FindFirstValue(ClaimTypes.NameIdentifier),
                out var parsedCallerId)
                ? parsedCallerId
                : (int?)null;

            await _auditLogService.LogAsync(
                callerId,
                "developer_role_granted",
                "User",
                user.Id.ToString(),
                "Developer role granted to the configured developer account.",
                HttpContext.Connection.RemoteIpAddress?.ToString());
        }
        catch (Exception ex)
        {
            // The grant already succeeded; never report it as failed because
            // the audit write had a transient problem.
            _logger.LogWarning(
                ex,
                "Developer role was granted, but the audit entry could not be written. UserId={UserId}.",
                user.Id);
        }

        return Ok(new { user.Id, Roles = roles });
    }
}
