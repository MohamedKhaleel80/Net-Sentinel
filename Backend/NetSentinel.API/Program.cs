using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading.RateLimiting;
using FirebaseAdmin;
using Google.Apis.Auth.OAuth2;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.ModelBinding.Metadata;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using NetSentinel.API.Data;
using NetSentinel.API.Hubs;
using NetSentinel.API.Models.Identity;
using NetSentinel.API.Models.Settings;
using NetSentinel.API.Services;
using NetSentinel.API.Services.Artifacts;
using NetSentinel.API.Services.Assistant;
using NetSentinel.API.Services.Firewall;
using NetSentinel.API.Services.Interfaces;
using NetSentinel.Ntopng.Extensions;

var builder = WebApplication.CreateBuilder(args);

// Capture uploads and Agent artifact transfer need a larger request body
// limit than the ASP.NET Core defaults. Individual actions still enforce the
// configured capture and upload limits.
builder.WebHost.ConfigureKestrel(options =>
{
    options.Limits.MaxRequestBodySize = 320L * 1024 * 1024;
});

builder.Services.Configure<FormOptions>(options =>
{
    options.MultipartBodyLengthLimit = 320L * 1024 * 1024;
});

//
// Database
//

builder.Services.AddDbContext<NetSentinelDbContext>(
    options =>
        options.UseSqlServer(
            builder.Configuration
                .GetConnectionString("DefaultConnection")));

//
// Settings
//

builder.Services.Configure<JwtSettings>(
    builder.Configuration.GetSection("JwtSettings"));

builder.Services.Configure<FirebaseSettings>(
    builder.Configuration.GetSection("FirebaseSettings"));

var firebaseSettings =
    builder.Configuration
        .GetSection("FirebaseSettings")
        .Get<FirebaseSettings>()
    ?? new FirebaseSettings();

if (firebaseSettings.Enabled)
{
    // FirebaseAdmin requires an explicit default app before
    // FirebaseMessaging.DefaultInstance can be used.
    if (string.IsNullOrWhiteSpace(firebaseSettings.CredentialsPath))
    {
        throw new InvalidOperationException(
            "FirebaseSettings:CredentialsPath is required when Firebase notifications are enabled.");
    }

    var credentialsPath = Path.IsPathRooted(firebaseSettings.CredentialsPath)
        ? firebaseSettings.CredentialsPath
        : Path.Combine(
            builder.Environment.ContentRootPath,
            firebaseSettings.CredentialsPath);

    if (!File.Exists(credentialsPath))
    {
        throw new InvalidOperationException(
            "FirebaseSettings:CredentialsPath does not point to an existing service-account file.");
    }

    FirebaseApp.Create(new AppOptions
    {
        Credential = GoogleCredential.FromFile(credentialsPath)
    });
}

builder.Services.Configure<SnortSettings>(
    builder.Configuration.GetSection("SnortSettings"));

builder.Services.Configure<IdsSettings>(
    builder.Configuration.GetSection("IdsSettings"));

builder.Services.Configure<DeveloperAccessOptions>(
    builder.Configuration.GetSection("DeveloperAccess"));

builder.Services.Configure<ArtifactStorageOptions>(
    builder.Configuration.GetSection("ArtifactStorage"));

builder.Services.Configure<AssistantOptions>(
    builder.Configuration.GetSection("Assistant"));

builder.Services.AddSingleton<ArtifactStorage>();

var jwtSettings =
    builder.Configuration
        .GetSection("JwtSettings")
        .Get<JwtSettings>()
    ?? throw new InvalidOperationException(
        "JwtSettings configuration is missing.");

if (string.IsNullOrWhiteSpace(
    jwtSettings.SecretKey))
{
    throw new InvalidOperationException(
        "JwtSettings:SecretKey is missing. Configure JwtSettings__SecretKey through environment-specific secret storage.");
}

var snortSettings =
    builder.Configuration
        .GetSection("SnortSettings")
        .Get<SnortSettings>()
    ?? throw new InvalidOperationException(
        "SnortSettings configuration is missing.");

if (string.IsNullOrWhiteSpace(snortSettings.ApiKey))
{
    throw new InvalidOperationException(
        "SnortSettings:ApiKey is missing. Configure SnortSettings__ApiKey through environment-specific secret storage.");
}

var corsAllowedOrigins =
    builder.Configuration
        .GetSection("Cors:AllowedOrigins")
        .Get<string[]>()
    ?? Array.Empty<string>();

if (!builder.Environment.IsDevelopment())
{
    if (corsAllowedOrigins.Length == 0 ||
        corsAllowedOrigins.Any(origin =>
            !Uri.TryCreate(origin, UriKind.Absolute, out var uri) ||
            (uri.Scheme != Uri.UriSchemeHttp &&
             uri.Scheme != Uri.UriSchemeHttps) ||
            uri.AbsolutePath != "/" ||
            !string.IsNullOrEmpty(uri.Query) ||
            !string.IsNullOrEmpty(uri.Fragment) ||
            !string.IsNullOrEmpty(uri.UserInfo)))
    {
        throw new InvalidOperationException(
            "Cors:AllowedOrigins must contain one or more exact HTTP or HTTPS origins without paths, queries, or wildcards.");
    }
}

static bool IsLoopbackOrigin(string origin)
{
    return Uri.TryCreate(origin, UriKind.Absolute, out var uri) &&
           (uri.Scheme == Uri.UriSchemeHttp ||
            uri.Scheme == Uri.UriSchemeHttps) &&
           uri.IsLoopback &&
           uri.AbsolutePath == "/" &&
           string.IsNullOrEmpty(uri.Query) &&
           string.IsNullOrEmpty(uri.Fragment) &&
           string.IsNullOrEmpty(uri.UserInfo);
}

//
// Identity
//

builder.Services
    .AddIdentity<ApplicationUser, IdentityRole<int>>(
        options =>
        {
            options.Password.RequireDigit = true;
            options.Password.RequireLowercase = true;
            options.Password.RequireUppercase = true;
            options.Password.RequireNonAlphanumeric = true;
            options.Password.RequiredLength = 8;

            options.User.RequireUniqueEmail = true;

            options.Lockout.DefaultLockoutTimeSpan =
                TimeSpan.FromMinutes(15);

            options.Lockout.MaxFailedAccessAttempts = 5;

            options.Lockout.AllowedForNewUsers = true;
        })
    .AddEntityFrameworkStores<NetSentinelDbContext>()
    .AddDefaultTokenProviders();

//
// JWT
//

var signingKey =
    new SymmetricSecurityKey(
        Encoding.UTF8.GetBytes(
            jwtSettings.SecretKey));

builder.Services
    .AddAuthentication(options =>
    {
        options.DefaultAuthenticateScheme =
            JwtBearerDefaults.AuthenticationScheme;

        options.DefaultChallengeScheme =
            JwtBearerDefaults.AuthenticationScheme;
    })
    .AddJwtBearer(options =>
    {
        options.TokenValidationParameters =
            new TokenValidationParameters
            {
                ValidateIssuer = true,

                ValidIssuer =
                    jwtSettings.Issuer,

                ValidateAudience = true,

                ValidAudience =
                    jwtSettings.Audience,

                ValidateIssuerSigningKey = true,

                IssuerSigningKey =
                    signingKey,

                ValidateLifetime = true,

                ClockSkew =
                    TimeSpan.FromMinutes(1)
            };

        options.Events = new JwtBearerEvents
        {
            OnMessageReceived = context =>
            {
                var accessToken = context.Request.Query["access_token"];
                var path = context.HttpContext.Request.Path;
                if (!string.IsNullOrEmpty(accessToken) && path.StartsWithSegments("/hubs/alerts"))
                {
                    context.Token = accessToken;
                }
                return Task.CompletedTask;
            }
        };
    });

//
// Authorization
//

builder.Services.AddAuthorization(options =>
{
    // Developer is a separate role. Requiring it explicitly keeps the
    // diagnostics surface unavailable to Viewer, SecurityAnalyst, and Admin.
    options.AddPolicy(
        "DeveloperDiagnostics",
        policy => policy
            .RequireAuthenticatedUser()
            .RequireRole(DeveloperAccountProvisioner.DeveloperRole));
});

//
// CORS
//

builder.Services.AddCors(options =>
{
    options.AddPolicy(
        "NetSentinelMobile",
        policy =>
        {
            policy
                .AllowAnyHeader()
                .AllowAnyMethod()
                .AllowCredentials();

            if (builder.Environment.IsDevelopment())
            {
                // Flutter web chooses a random localhost port per run. Allow
                // loopback origins only in Development; deployed environments
                // remain restricted to the configured exact origins.
                policy.SetIsOriginAllowed(origin =>
                    corsAllowedOrigins.Contains(
                        origin,
                        StringComparer.OrdinalIgnoreCase) ||
                    IsLoopbackOrigin(origin));
            }
            else if (corsAllowedOrigins.Length > 0)
            {
                policy.WithOrigins(corsAllowedOrigins);
            }
        });
});

//
// Rate Limiting
//

builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = 429;

    options.AddPolicy(
        "api",
        context =>
        {
            var ipAddress =
                context.Connection.RemoteIpAddress?.ToString()
                ?? "unknown";

            // Auth endpoints must stay on the strict partition even if the
            // global controller policy wins over the controller attribute.
            if (context.Request.Path.StartsWithSegments("/api/auth"))
            {
                return RateLimitPartition.GetFixedWindowLimiter(
                    $"auth:{ipAddress}",
                    _ => new FixedWindowRateLimiterOptions
                    {
                        PermitLimit = 20,
                        Window = TimeSpan.FromMinutes(1),
                        QueueLimit = 0
                    });
            }

            // The assistant is chatty by nature; bind it to a stricter
            // per-user budget than ordinary monitoring reads.
            if (context.Request.Path.StartsWithSegments("/api/assistant"))
            {
                var assistantUserId =
                    context.User.FindFirstValue(ClaimTypes.NameIdentifier);

                return RateLimitPartition.GetFixedWindowLimiter(
                    !string.IsNullOrWhiteSpace(assistantUserId)
                        ? $"assistant:user:{assistantUserId}"
                        : $"assistant:ip:{ipAddress}",
                    _ => new FixedWindowRateLimiterOptions
                    {
                        PermitLimit = 20,
                        Window = TimeSpan.FromMinutes(1),
                        QueueLimit = 0
                    });
            }

            // Diagnostics stay on a stricter partition even if the
            // controller-specific metadata loses to the global policy.
            if (context.Request.Path.StartsWithSegments("/api/developer"))
            {
                var developerUserId =
                    context.User.FindFirstValue(
                        ClaimTypes.NameIdentifier);

                return RateLimitPartition.GetFixedWindowLimiter(
                    !string.IsNullOrWhiteSpace(developerUserId)
                        ? $"diagnostics:user:{developerUserId}"
                        : $"diagnostics:ip:{ipAddress}",
                    _ => new FixedWindowRateLimiterOptions
                    {
                        PermitLimit = 10,
                        Window = TimeSpan.FromMinutes(1),
                        QueueLimit = 0
                    });
            }

            var userId =
                context.User.FindFirstValue(
                    ClaimTypes.NameIdentifier);

            var partitionKey =
                !string.IsNullOrWhiteSpace(userId)
                    ? $"user:{userId}"
                    : $"ip:{ipAddress}";

            return RateLimitPartition.GetFixedWindowLimiter(
                partitionKey,
                _ => new FixedWindowRateLimiterOptions
                {
                    PermitLimit = 100,
                    Window = TimeSpan.FromMinutes(1),
                    QueueLimit = 0
                });
        });

    options.AddPolicy(
        "auth",
        context =>
        {
            var ipAddress =
                context.Connection.RemoteIpAddress?.ToString()
                ?? "unknown";

            return RateLimitPartition.GetFixedWindowLimiter(
                $"auth:{ipAddress}",
                _ => new FixedWindowRateLimiterOptions
                {
                    PermitLimit = 20,
                    Window = TimeSpan.FromMinutes(1),
                    QueueLimit = 0
                });
        });

    options.AddPolicy(
        "diagnostics",
        context =>
        {
            var userId =
                context.User.FindFirstValue(ClaimTypes.NameIdentifier);
            var ipAddress =
                context.Connection.RemoteIpAddress?.ToString()
                ?? "unknown";

            return RateLimitPartition.GetFixedWindowLimiter(
                !string.IsNullOrWhiteSpace(userId)
                    ? $"diagnostics:user:{userId}"
                    : $"diagnostics:ip:{ipAddress}",
                _ => new FixedWindowRateLimiterOptions
                {
                    PermitLimit = 10,
                    Window = TimeSpan.FromMinutes(1),
                    QueueLimit = 0
                });
        });
});

//
// SignalR
//

builder.Services.AddSignalR();

//
// Application Services
//

builder.Services.AddScoped<IJwtService, JwtService>();
builder.Services.AddScoped<IAuthService, AuthService>();

builder.Services.AddScoped<ISnortService, SnortService>();
builder.Services.AddSingleton<ISnortIngestionMonitor, SnortIngestionMonitor>();

builder.Services.AddScoped<IIdsService, IdsService>();

builder.Services.AddScoped<IAlertService, AlertService>();
builder.Services.AddScoped<IAlertNotificationService, AlertNotificationService>();

builder.Services.AddScoped<IIncidentService, IncidentService>();

builder.Services.AddSingleton<IFirewallCommandRunner, ProcessFirewallCommandRunner>();
builder.Services.AddSingleton<IFirewallService>(serviceProvider =>
    new FirewallService(
        serviceProvider.GetRequiredService<IFirewallCommandRunner>(),
        serviceProvider.GetRequiredService<ILogger<FirewallService>>()));
builder.Services.AddScoped<IBlockIpService, BlockIpService>();

builder.Services.AddScoped<IAuditLogService, AuditLogService>();

builder.Services.AddScoped<IDashboardService, DashboardService>();

builder.Services.AddScoped<IDeviceService, DeviceService>();

builder.Services.AddScoped<IFcmNotificationService, FcmNotificationService>();
builder.Services.AddScoped<
    IDeveloperDiagnosticsService,
    DeveloperDiagnosticsService>();

builder.Services.AddScoped<ICaptureService, CaptureService>();
builder.Services.AddScoped<IArtifactService, ArtifactService>();
builder.Services.AddScoped<IAnalysisService, AnalysisService>();

// AI assistant: provider credentials stay in backend configuration. Every
// tool is a read-only allowlisted adapter over an existing service.
builder.Services.AddHttpClient("assistant");
builder.Services.AddSingleton<IAssistantProvider, GeminiAssistantProvider>();
builder.Services.AddSingleton<IAssistantProvider, OllamaAssistantProvider>();
builder.Services.AddScoped<IAssistantTool, IdsStatusTool>();
builder.Services.AddScoped<IAssistantTool, RecentAlertsTool>();
builder.Services.AddScoped<IAssistantTool, TrafficSummaryTool>();
builder.Services.AddScoped<IAssistantTool, ActiveHostsTool>();
builder.Services.AddScoped<IAssistantTool, ActiveFlowsTool>();
builder.Services.AddScoped<IAssistantTool, CaptureArtifactsTool>();
builder.Services.AddScoped<IAssistantTool, CaptureAnalysisTool>();
builder.Services.AddScoped<IAssistantTool, CaptureJobsTool>();
builder.Services.AddScoped<IAssistantTool, MonitoredDevicesTool>();
builder.Services.AddScoped<IAssistantService, AssistantService>();

builder.Services.AddNtopngModule(builder.Configuration);

builder.Services.AddScoped<
    IDeviceDiscoveryService,
    DeviceDiscoveryService>();

//
// Background Services
//

builder.Services.AddHostedService<SnortAlertBackgroundService>();
builder.Services.AddHostedService<ArtifactRetentionService>();

//
// Controllers / OpenAPI
//

builder.Services
    .AddControllers(options =>
    {
        // Keep automatic model-validation error keys aligned with the JSON
        // contract and with AuthService's explicit validation errors.
        options.ModelMetadataDetailsProviders.Add(
            new SystemTextJsonValidationMetadataProvider(
                JsonNamingPolicy.CamelCase));
    })
    .AddJsonOptions(options =>
        options.JsonSerializerOptions.Converters.Add(
            new JsonStringEnumConverter()));

builder.Services.AddOpenApi();
builder.Services.AddSwaggerGen();

//
// Http Context
//

builder.Services.AddHttpContextAccessor();

var app = builder.Build();

//
// Database Roles
//

if (!app.Environment.IsEnvironment("Testing"))
{
    using var scope =
        app.Services.CreateScope();

    await RoleSeeder.SeedAsync(
        scope.ServiceProvider);

    var startupLogger = scope.ServiceProvider
        .GetRequiredService<ILoggerFactory>()
        .CreateLogger("NetSentinel.Startup");

    await DeveloperAccountProvisioner
        .ProvisionFromConfigurationAsync(
            scope.ServiceProvider,
            startupLogger);
}

//
// Development OpenAPI
//

if (app.Environment.IsDevelopment())
{
    app.MapOpenApi();

    app.UseSwagger();
    app.UseSwaggerUI(options =>
    {
        options.SwaggerEndpoint(
            "/swagger/v1/swagger.json",
            "NetSentinel API v1");
    });
}

//
// Middleware
//

app.UseCors("NetSentinelMobile");

app.UseAuthentication();

// Authentication runs first so rate-limit partitions can use the user id.
app.UseRateLimiter();

app.UseAuthorization();

//
// Endpoints
//

app.MapControllers()
    .RequireRateLimiting("api");

app.MapHub<AlertHub>(
    "/hubs/alerts");

app.Run();

public partial class Program;