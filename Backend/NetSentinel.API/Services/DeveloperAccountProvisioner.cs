using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;
using NetSentinel.API.Models.Identity;
using NetSentinel.API.Models.Settings;

namespace NetSentinel.API.Services;

/// <summary>
/// Grants the Developer role through a trusted backend path. The role is never
/// assigned by public registration, is never inferred from an email on the
/// client, and never changes the account's other roles.
/// </summary>
public static class DeveloperAccountProvisioner
{
    public const string DeveloperRole = "Developer";

    /// <summary>
    /// Startup path. Uses the configured DeveloperAccess options. It never
    /// creates an account and never grants Administrator.
    /// </summary>
    public static async Task ProvisionFromConfigurationAsync(
        IServiceProvider services,
        ILogger logger,
        CancellationToken cancellationToken = default)
    {
        var options = services
            .GetRequiredService<IOptions<DeveloperAccessOptions>>()
            .Value;

        await ProvisionAsync(
            services,
            options,
            logger,
            cancellationToken);
    }

    /// <summary>
    /// Grants Developer to the one configured, existing account when
    /// provisioning is enabled. Existing roles are preserved.
    /// </summary>
    public static async Task<bool> ProvisionAsync(
        IServiceProvider services,
        DeveloperAccessOptions options,
        ILogger logger,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (!options.ProvisionOnStartup)
        {
            return false;
        }

        var configuredEmail = options.Email?.Trim();
        if (string.IsNullOrWhiteSpace(configuredEmail))
        {
            logger.LogWarning(
                "Developer access startup provisioning is enabled, but no account email is configured.");
            return false;
        }

        var userManager =
            services.GetRequiredService<UserManager<ApplicationUser>>();

        var user = await userManager.FindByEmailAsync(configuredEmail);
        if (user == null)
        {
            logger.LogWarning(
                "Developer access startup provisioning skipped because the configured account does not exist.");
            return false;
        }

        if (!user.IsActive)
        {
            logger.LogWarning(
                "Developer access startup provisioning skipped because the configured account is inactive. UserId={UserId}.",
                user.Id);
            return false;
        }

        var roles = await userManager.GetRolesAsync(user);
        if (roles.Contains(DeveloperRole, StringComparer.Ordinal))
        {
            return false;
        }

        var result =
            await userManager.AddToRoleAsync(user, DeveloperRole);

        if (!result.Succeeded)
        {
            throw new InvalidOperationException(
                "The Developer role could not be provisioned for the configured account: " +
                string.Join(
                    "; ",
                    result.Errors.Select(error => error.Description)));
        }

        logger.LogInformation(
            "Developer role provisioned for the configured account. UserId={UserId}. Existing roles were preserved.",
            user.Id);

        return true;
    }
}
