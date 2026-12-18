using System.Net.Http.Headers;
using System.Text;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using NetSentinel.Ntopng.Options;
using NetSentinel.Ntopng.Services;

namespace NetSentinel.Ntopng.Extensions;

public static class NtopngServiceCollectionExtensions
{
    public static IServiceCollection AddNtopngModule(
        this IServiceCollection services,
        IConfiguration configuration)
    {
        services
            .AddOptions<NtopngOptions>()
            .Bind(configuration.GetSection(NtopngOptions.SectionName))
            .ValidateOnStart();

        services.AddSingleton<
            IValidateOptions<NtopngOptions>,
            NtopngOptionsValidator>();

        services.AddHttpClient<INtopngClient, NtopngClient>(
            (serviceProvider, client) =>
            {
                var options = serviceProvider
                    .GetRequiredService<IOptions<NtopngOptions>>()
                    .Value;

                client.BaseAddress = new Uri(
                    options.BaseUrl.TrimEnd('/') + "/");

                client.Timeout = TimeSpan.FromSeconds(
                    options.TimeoutSeconds);

                // ntopng protects its REST API with HTTP Basic auth. Without
                // this header it redirects to the HTML login page, which then
                // surfaces as an unhelpful JSON parse failure.
                var credentials = Convert.ToBase64String(
                    Encoding.UTF8.GetBytes(
                        $"{options.Username}:{options.Password}"));

                client.DefaultRequestHeaders.Authorization =
                    new AuthenticationHeaderValue("Basic", credentials);

                client.DefaultRequestHeaders.Accept.Add(
                    new MediaTypeWithQualityHeaderValue(
                        "application/json"));
            });

        return services;
    }
}
