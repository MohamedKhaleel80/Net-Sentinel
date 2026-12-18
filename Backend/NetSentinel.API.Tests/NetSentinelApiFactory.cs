using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using NetSentinel.API.Data;
using NetSentinel.API.Services;

namespace NetSentinel.API.Tests;

/// <summary>
/// Hosts the real API pipeline with an isolated in-memory database and
/// test-only configuration. No developer database or external service is used.
/// </summary>
public sealed class NetSentinelApiFactory : WebApplicationFactory<Program>
{
    private readonly string _databaseName =
        $"NetSentinelTests-{Guid.NewGuid():N}";

    private bool _initialized;
    private readonly SemaphoreSlim _initializationGate = new(1, 1);

    public const string JwtSecret =
        "test-only-signing-key-0123456789-abcdefghijklmnopqrstuvwxyz";

    private static readonly IReadOnlyDictionary<string, string> TestEnvironment =
        new Dictionary<string, string>
        {
            ["ASPNETCORE_ENVIRONMENT"] = "Testing",
            ["ConnectionStrings__DefaultConnection"] =
                "Server=(localdb)\\unused;Database=NetSentinelTests;Trusted_Connection=True;",
            ["JwtSettings__SecretKey"] = JwtSecret,
            ["JwtSettings__Issuer"] = "NetSentinel.API",
            ["JwtSettings__Audience"] = "NetSentinel.Mobile",
            ["JwtSettings__AccessTokenExpirationMinutes"] = "30",
            ["JwtSettings__RefreshTokenExpirationDays"] = "7",
            ["SnortSettings__ApiKey"] = "test-snort-api-key",
            ["SnortSettings__Enabled"] = "false",
            ["SnortSettings__BaseUrl"] = "http://127.0.0.1:9",
            ["IdsSettings__ApiKey"] = "test-ids-api-key",
            ["IdsSettings__HeartbeatTimeoutSeconds"] = "90",
            ["Ntopng__BaseUrl"] = "http://127.0.0.1:3000",
            ["Ntopng__Username"] = "admin",
            ["Ntopng__Password"] = "test-ntopng-password",
            ["Ntopng__InterfaceId"] = "1",
            ["FirebaseSettings__Enabled"] = "false",
            ["Cors__AllowedOrigins__0"] = "http://localhost:3000",
            ["DeveloperAccess__Email"] = "configured-developer@example.com",
            ["DeveloperAccess__ProvisionOnStartup"] = "false",
            ["ArtifactStorage__RootPath"] =
                System.IO.Path.Combine(
                    System.IO.Path.GetTempPath(),
                    "NetSentinelApiTests",
                    "artifacts"),
        };

    private static readonly object EnvironmentGate = new();
    private static readonly Dictionary<string, string?> PreviousValues = new();
    private static int _environmentUsers;
    private bool _environmentAcquired;

    public NetSentinelApiFactory()
    {
        // Program.cs reads several settings while the builder is created,
        // before WebApplicationFactory configuration callbacks run. Process
        // environment variables are therefore the only reliable way to supply
        // them to the real startup path.
        AcquireTestEnvironment();
        _environmentAcquired = true;
    }

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Testing");

        builder.ConfigureAppConfiguration((_, configuration) =>
        {
            configuration.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["JwtSettings:SecretKey"] = JwtSecret,
                ["JwtSettings:Issuer"] = "NetSentinel.API",
                ["JwtSettings:Audience"] = "NetSentinel.Mobile",
                ["JwtSettings:AccessTokenExpirationMinutes"] = "30",
                ["JwtSettings:RefreshTokenExpirationDays"] = "7",
                ["SnortSettings:ApiKey"] = "test-snort-api-key",
                ["SnortSettings:Enabled"] = "false",
                ["IdsSettings:ApiKey"] = "test-ids-api-key",
                ["IdsSettings:HeartbeatTimeoutSeconds"] = "90",
                ["Ntopng:BaseUrl"] = "http://127.0.0.1:3000",
                ["Ntopng:Username"] = "admin",
                ["Ntopng:Password"] = "test-ntopng-password",
                ["Ntopng:InterfaceId"] = "1",
                ["FirebaseSettings:Enabled"] = "false",
                ["Cors:AllowedOrigins:0"] = "http://localhost:3000",
                ["DeveloperAccess:Email"] = "configured-developer@example.com",
                ["DeveloperAccess:ProvisionOnStartup"] = "false",
                ["ArtifactStorage:RootPath"] =
                    System.IO.Path.Combine(
                        System.IO.Path.GetTempPath(),
                        "NetSentinelApiTests",
                        "artifacts"),
            });
        });

        builder.ConfigureServices(services =>
        {
            // AddDbContext registers both the options and a provider-specific
            // IDbContextOptionsConfiguration. Both must be removed or EF sees
            // SQL Server and InMemory registered at the same time.
            services.RemoveAll<DbContextOptions<NetSentinelDbContext>>();
            services.RemoveAll<IDbContextOptionsConfiguration<NetSentinelDbContext>>();
            services.AddDbContext<NetSentinelDbContext>(options =>
                options.UseInMemoryDatabase(_databaseName));
        });
    }

    public async Task InitializeAsync()
    {
        if (_initialized) return;

        await _initializationGate.WaitAsync();
        try
        {
            if (_initialized) return;

            using var scope = Services.CreateScope();
            var database = scope.ServiceProvider
                .GetRequiredService<NetSentinelDbContext>();

            await database.Database.EnsureCreatedAsync();
            await RoleSeeder.SeedAsync(scope.ServiceProvider);

            _initialized = true;
        }
        finally
        {
            _initializationGate.Release();
        }
    }

    private static void AcquireTestEnvironment()
    {
        lock (EnvironmentGate)
        {
            if (_environmentUsers == 0)
            {
                PreviousValues.Clear();
                foreach (var (key, value) in TestEnvironment)
                {
                    PreviousValues[key] = Environment.GetEnvironmentVariable(key);
                    Environment.SetEnvironmentVariable(key, value);
                }
            }

            _environmentUsers++;
        }
    }

    private static void ReleaseTestEnvironment()
    {
        lock (EnvironmentGate)
        {
            if (_environmentUsers == 0) return;

            _environmentUsers--;
            if (_environmentUsers != 0) return;

            foreach (var (key, value) in PreviousValues)
            {
                Environment.SetEnvironmentVariable(key, value);
            }

            PreviousValues.Clear();
        }
    }

    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);
        if (disposing)
        {
            if (_environmentAcquired)
            {
                ReleaseTestEnvironment();
                _environmentAcquired = false;
            }

            _initializationGate.Dispose();
        }
    }
}
