using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using NetSentinel.API.Data;
using NetSentinel.API.DTOs.Auth;
using NetSentinel.API.Models.Entities;
using NetSentinel.API.Models.Identity;
using NetSentinel.API.Services.Interfaces;

namespace NetSentinel.API.Services;

public class AuthService : IAuthService
{
    private const string DefaultRegistrationRole = "Viewer";

    private readonly UserManager<ApplicationUser> _userManager;
    private readonly NetSentinelDbContext _dbContext;
    private readonly IJwtService _jwtService;
    private readonly IAuditLogService _auditLogService;
    private readonly ILogger<AuthService> _logger;

    public AuthService(
        UserManager<ApplicationUser> userManager,
        NetSentinelDbContext dbContext,
        IJwtService jwtService,
        IAuditLogService auditLogService,
        ILogger<AuthService> logger)
    {
        _userManager = userManager;
        _dbContext = dbContext;
        _jwtService = jwtService;
        _auditLogService = auditLogService;
        _logger = logger;
    }

    public async Task<AuthResponse> RegisterAsync(
        RegisterRequest request)
    {
        var displayName = request.DisplayName?.Trim() ?? string.Empty;
        var email = request.Email?.Trim().ToLowerInvariant() ?? string.Empty;
        var password = request.Password ?? string.Empty;

        var validationErrors = ValidateRegistration(
            displayName,
            email,
            password);

        if (validationErrors.Count > 0)
        {
            throw new AuthValidationException(validationErrors);
        }

        var existingUser =
            await _userManager.FindByEmailAsync(email);

        if (existingUser != null)
        {
            // Do not reveal whether this address is already registered.
            throw new AuthConflictException();
        }

        var user = new ApplicationUser
        {
            UserName = email,
            Email = email,
            DisplayName = displayName,
            IsActive = true
        };

        IdentityResult result;

        try
        {
            result = await _userManager.CreateAsync(user, password);
        }
        catch (DbUpdateException ex)
        {
            // Covers the race where two registrations pass the lookup above.
            _logger.LogWarning(
                ex,
                "Registration conflicted with an existing account.");

            throw new AuthConflictException();
        }

        if (!result.Succeeded)
        {
            throw new AuthValidationException(
                MapIdentityErrors(result));
        }

        var roleResult =
            await _userManager.AddToRoleAsync(
                user,
                DefaultRegistrationRole);

        if (!roleResult.Succeeded)
        {
            _logger.LogError(
                "Failed to assign the default role to user {UserId}: {Errors}",
                user.Id,
                string.Join("; ", roleResult.Errors.Select(x => x.Description)));

            // Do not leave an account that can sign in without a role.
            await _userManager.DeleteAsync(user);

            throw new InvalidOperationException(
                "The account could not be created. Please try again later.");
        }

        await LogAuditSafelyAsync(
            user.Id,
            "Register",
            "ApplicationUser",
            user.Id.ToString(),
            "New user account registered.",
            null);

        return await CreateAuthResponseAsync(user);
    }

    public async Task<AuthResponse> LoginAsync(
        LoginRequest request)
    {
        var email = request.Email?.Trim().ToLowerInvariant() ?? string.Empty;

        var user =
            await _userManager.FindByEmailAsync(email);

        if (user == null)
        {
            throw new UnauthorizedAccessException(
                "Invalid email or password.");
        }

        // Identity only tracks failed attempts; the check must be explicit.
        if (await _userManager.IsLockedOutAsync(user) || !user.IsActive)
        {
            throw new UnauthorizedAccessException(
                "Invalid email or password.");
        }

        var passwordValid =
            await _userManager.CheckPasswordAsync(
                user,
                request.Password ?? string.Empty);

        if (!passwordValid)
        {
            await _userManager.AccessFailedAsync(user);

            throw new UnauthorizedAccessException(
                "Invalid email or password.");
        }

        await _userManager.ResetAccessFailedCountAsync(user);

        await LogAuditSafelyAsync(
            user.Id,
            "Login",
            "ApplicationUser",
            user.Id.ToString(),
            "User logged in successfully.",
            null);

        return await CreateAuthResponseAsync(user);
    }

    public async Task<AuthResponse> RefreshTokenAsync(
        RefreshTokenRequest request)
    {
        var refreshToken =
            await _dbContext.RefreshTokens
                .Include(x => x.User)
                .FirstOrDefaultAsync(
                    x => x.Token ==
                         request.RefreshToken);

        if (refreshToken == null)
        {
            throw new UnauthorizedAccessException(
                "Invalid refresh token.");
        }

        if (!refreshToken.IsActive)
        {
            throw new UnauthorizedAccessException(
                "Refresh token is expired or revoked.");
        }

        var user = refreshToken.User;

        if (!user.IsActive)
        {
            throw new UnauthorizedAccessException(
                "This account is inactive.");
        }

        refreshToken.RevokedAt =
            DateTimeOffset.UtcNow;

        var newRefreshTokenValue =
            _jwtService.GenerateRefreshToken();

        var newRefreshToken =
            new RefreshToken
            {
                UserId = user.Id,

                Token =
                    newRefreshTokenValue,

                ExpiresAt =
                    _jwtService
                        .GetRefreshTokenExpiration()
            };

        refreshToken.ReplacedByToken =
            newRefreshTokenValue;

        _dbContext.RefreshTokens.Add(
            newRefreshToken);

        await _dbContext.SaveChangesAsync();

        var accessToken =
            await _jwtService
                .GenerateAccessTokenAsync(user);

        await LogAuditSafelyAsync(
            user.Id,
            "RefreshToken",
            "RefreshToken",
            newRefreshToken.Id.ToString(),
            "Access token refreshed successfully.",
            null);

        return new AuthResponse
        {
            UserId = user.Id,
            DisplayName =
                user.DisplayName ?? string.Empty,
            Email =
                user.Email ?? string.Empty,
            AccessToken = accessToken,
            RefreshToken =
                newRefreshTokenValue,
            AccessTokenExpiresAt =
                _jwtService
                    .GetAccessTokenExpiration(),
            RefreshTokenExpiresAt =
                newRefreshToken.ExpiresAt
        };
    }

    private static Dictionary<string, string[]> ValidateRegistration(
        string displayName,
        string email,
        string password)
    {
        var errors = new Dictionary<string, string[]>();

        if (string.IsNullOrWhiteSpace(displayName))
        {
            errors["displayName"] = ["Display name is required."];
        }
        else if (displayName.Length > 100)
        {
            errors["displayName"] =
                ["Display name must be 100 characters or fewer."];
        }

        if (string.IsNullOrWhiteSpace(email))
        {
            errors["email"] = ["Email is required."];
        }
        else if (email.Length > 256 ||
                 !new EmailAddressAttribute().IsValid(email))
        {
            errors["email"] = ["Enter a valid email address."];
        }

        if (string.IsNullOrEmpty(password))
        {
            errors["password"] = ["Password is required."];
        }
        else if (password.Length is < 8 or > 128)
        {
            errors["password"] =
                ["Password must be between 8 and 128 characters."];
        }

        return errors;
    }

    private static Dictionary<string, string[]> MapIdentityErrors(
        IdentityResult result)
    {
        var errors = new Dictionary<string, List<string>>();

        foreach (var error in result.Errors)
        {
            var field = error.Code switch
            {
                "DuplicateEmail" or "DuplicateUserName" or
                "InvalidEmail" or "InvalidUserName" => "email",
                "PasswordTooShort" or "PasswordTooLong" or
                "PasswordRequiresDigit" or "PasswordRequiresLower" or
                "PasswordRequiresUpper" or
                "PasswordRequiresNonAlphanumeric" or
                "PasswordRequiresUniqueChars" or
                "PasswordMismatch" => "password",
                _ => "registration"
            };

            if (!errors.TryGetValue(field, out var messages))
            {
                messages = [];
                errors[field] = messages;
            }

            messages.Add(error.Description);
        }

        return errors.ToDictionary(
            pair => pair.Key,
            pair => pair.Value.ToArray());
    }

    private async Task LogAuditSafelyAsync(
        int? userId,
        string action,
        string entityName,
        string? entityId,
        string? description,
        string? ipAddress)
    {
        try
        {
            await _auditLogService.LogAsync(
                userId,
                action,
                entityName,
                entityId,
                description,
                ipAddress);
        }
        catch (Exception ex)
        {
            _logger.LogError(
                ex,
                "Audit log write failed for action {Action}.",
                action);
        }
    }

    private async Task<AuthResponse>
        CreateAuthResponseAsync(
            ApplicationUser user)
    {
        var accessToken =
            await _jwtService
                .GenerateAccessTokenAsync(user);

        var refreshTokenValue =
            _jwtService
                .GenerateRefreshToken();

        var refreshToken =
            new RefreshToken
            {
                UserId = user.Id,

                Token =
                    refreshTokenValue,

                ExpiresAt =
                    _jwtService
                        .GetRefreshTokenExpiration()
            };

        _dbContext.RefreshTokens.Add(
            refreshToken);

        await _dbContext.SaveChangesAsync();

        return new AuthResponse
        {
            UserId = user.Id,

            DisplayName =
                user.DisplayName ?? string.Empty,

            Email =
                user.Email ?? string.Empty,

            AccessToken =
                accessToken,

            RefreshToken =
                refreshTokenValue,

            AccessTokenExpiresAt =
                _jwtService
                    .GetAccessTokenExpiration(),

            RefreshTokenExpiresAt =
                refreshToken.ExpiresAt
        };
    }
}