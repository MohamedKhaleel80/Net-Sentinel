using System.Net;
using System.Net.Http.Headers;
using System.Text;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NetSentinel.Ntopng.Extensions;
using NetSentinel.Ntopng.Models.Traffic;
using NetSentinel.Ntopng.Options;
using NetSentinel.Ntopng.Services;

namespace NetSentinel.API.Tests;

public sealed class NtopngParsingTests
{
    private static readonly NtopngOptions Options = new()
    {
        BaseUrl = "http://ntopng.test",
        Username = "admin",
        Password = "secret",
        InterfaceId = 1,
        DefaultPageSize = 50,
        MaxPageSize = 200,
    };

    [Fact]
    public async Task Summary_parses_live_ntopng_interface_shape()
    {
        const string json = """
            {
              "rc": 0,
              "rsp": {
                "ifname": "eth0",
                "status": "up",
                "throughput": {
                  "download": { "bps": 125000.5 },
                  "upload": { "bps": 42000.25 }
                },
                "bytes_download": 123456789,
                "bytes_upload": 98765432,
                "num_hosts": 12,
                "num_flows": 34
              }
            }
            """;

        var (client, handler) = CreateClient(json);

        var summary = await client.GetTrafficSummaryAsync();

        Assert.Equal("eth0", summary.InterfaceName);
        Assert.Equal("up", summary.Status);
        Assert.Equal(125000.5, summary.IncomingBitsPerSecond);
        Assert.Equal(42000.25, summary.OutgoingBitsPerSecond);
        Assert.Equal(123456789, summary.ReceivedBytes);
        Assert.Equal(98765432, summary.TransmittedBytes);
        Assert.Equal(12, summary.ActiveHosts);
        Assert.Equal(34, summary.ActiveFlows);
        Assert.Contains("ifid=1", handler.LastRequestUri);
        Assert.Contains("interface/data.lua", handler.LastRequestUri);
    }

    [Fact]
    public async Task Hosts_parse_nested_byte_keys_and_paging()
    {
        const string json = """
            {
              "rc": 0,
              "rsp": {
                "data": [
                  {
                    "ip": "10.0.0.5",
                    "mac": "AA:BB:CC:DD:EE:FF",
                    "name": "workstation",
                    "bytes": { "sent": 300, "recvd": 700, "total": 1000 },
                    "thpt": { "bps": 2048.5, "pps": 3.25 },
                    "num_flows": 4,
                    "last_seen": 1700000000
                  }
                ]
              }
            }
            """;

        var (client, _) = CreateClient(json);

        var page = await client.GetActiveHostsAsync(1, 50);

        var host = Assert.Single(page.Items);
        Assert.Equal("10.0.0.5", host.IpAddress);
        Assert.Equal("workstation", host.Hostname);
        Assert.Equal(700, host.ReceivedBytes);
        Assert.Equal(300, host.TransmittedBytes);
        Assert.Equal(1000, host.TotalBytes);
        Assert.Equal(2048.5, host.ThroughputBitsPerSecond);
        Assert.Equal(3.25, host.ThroughputPacketsPerSecond);
        Assert.Equal(4, host.ActiveFlowCount);
        Assert.Null(page.TotalCount);
        Assert.False(page.HasMore);
    }

    [Fact]
    public async Task Flows_convert_breakdown_percentages_to_rx_tx_bytes()
    {
        const string json = """
            {
              "rc": 0,
              "rsp": {
                "totalRows": 7,
                "data": [
                  {
                    "key": "flow-key-1",
                    "client": {
                      "ip": "10.0.0.5",
                      "name": "workstation",
                      "port": 51515
                    },
                    "server": {
                      "ip": "93.184.216.34",
                      "name": "example.com",
                      "port": 443
                    },
                    "protocol": { "l4": "TCP", "l7": "HTTPS" },
                    "status": "established",
                    "bytes": 1000,
                    "breakdown": { "cli2srv": 20, "srv2cli": 80 },
                    "thpt": { "bps": 8192.0, "pps": 12.5 },
                    "duration": 5,
                    "first_seen": 1700000000000,
                    "last_seen": 1700000005000
                  }
                ]
              }
            }
            """;

        var (client, _) = CreateClient(json);

        var page = await client.GetActiveFlowsAsync(2, 3);

        var flow = Assert.Single(page.Items);
        Assert.Equal("flow-key-1", flow.FlowKey);
        Assert.Equal("10.0.0.5", flow.SourceIp);
        Assert.Equal("workstation", flow.SourceName);
        Assert.Equal(51515, flow.SourcePort);
        Assert.Equal("93.184.216.34", flow.DestinationIp);
        Assert.Equal("example.com", flow.DestinationName);
        Assert.Equal(443, flow.DestinationPort);
        Assert.Equal("TCP", flow.TransportProtocol);
        Assert.Equal("HTTPS", flow.ApplicationProtocol);
        Assert.Equal(800, flow.ReceivedBytes);
        Assert.Equal(200, flow.TransmittedBytes);
        Assert.Equal(1000, flow.TotalBytes);
        Assert.Equal(8192.0, flow.ThroughputBitsPerSecond);
        Assert.Equal(12.5, flow.ThroughputPacketsPerSecond);
        Assert.Equal(5, flow.DurationSeconds);
        Assert.NotNull(flow.StartTimeUtc);
        Assert.NotNull(flow.LastSeenUtc);
        Assert.Equal(7, page.TotalCount);
        Assert.True(page.HasMore);
    }

    [Fact]
    public async Task Protocol_stats_parse_label_value_list()
    {
        const string json = """
            {
              "rc": 0,
              "rsp": [
                { "label": "HTTPS", "value": 75 },
                { "label": "DNS", "value": 25 }
              ]
            }
            """;

        var (client, _) = CreateClient(json);

        var protocols = await client.GetProtocolStatsAsync();

        Assert.Equal(["HTTPS", "DNS"], protocols.Select(p => p.Name));
        Assert.Equal(75, protocols[0].Percentage);
        Assert.Equal("count", protocols[0].Metric);
    }

    [Fact]
    public async Task Health_reports_configured_interface_id_and_name()
    {
        const string json = """
            {
              "rc": 0,
              "rsp": { "ifname": "eth0", "status": "up" }
            }
            """;

        var (client, handler) = CreateClient(json);

        var health = await client.CheckHealthAsync();

        Assert.True(health.Reachable);
        Assert.True(health.Authenticated);
        Assert.Equal("ok", health.Status);
        Assert.Equal(1, health.InterfaceId);
        Assert.Equal("eth0", health.InterfaceName);
        Assert.Contains("ifid=1", handler.LastRequestUri);
    }

    [Fact]
    public async Task Health_reports_login_page_as_authentication_failure()
    {
        const string html = """
            <html><body>
              <form action="/lua/login.lua" method="post">
                <input name="username" />
                <input name="password" />
              </form>
            </body></html>
            """;

        var (client, _) = CreateClient(
            html,
            statusCode: HttpStatusCode.OK,
            mediaType: "text/html");

        var health = await client.CheckHealthAsync();

        Assert.True(health.Reachable);
        Assert.False(health.Authenticated);
        Assert.Equal("AuthenticationFailed", health.Status);
        Assert.Contains("credentials", health.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Registered_client_sends_basic_auth_and_accepts_json()
    {
        const string json = """{ "rc": 0, "rsp": { "ifname": "eth0" } }""";
        var handler = new StubHttpMessageHandler(_ => new HttpResponseMessage(
            HttpStatusCode.OK)
        {
            Content = new StringContent(json, Encoding.UTF8, "application/json"),
        });

        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Ntopng:BaseUrl"] = Options.BaseUrl,
                ["Ntopng:Username"] = Options.Username,
                ["Ntopng:Password"] = Options.Password,
                ["Ntopng:InterfaceId"] = "1",
            })
            .Build();

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddNtopngModule(configuration);
        services.ConfigureHttpClientDefaults(builder =>
            builder.ConfigurePrimaryHttpMessageHandler(() => handler));

        await using var provider = services.BuildServiceProvider();
        var client = provider.GetRequiredService<INtopngClient>();

        var summary = await client.GetTrafficSummaryAsync();

        Assert.Equal("eth0", summary.InterfaceName);
        var authorization = handler.LastRequest?.Headers.Authorization;
        Assert.NotNull(authorization);
        Assert.Equal("Basic", authorization.Scheme);
        Assert.Equal(
            Convert.ToBase64String(
                Encoding.UTF8.GetBytes($"{Options.Username}:{Options.Password}")),
            authorization.Parameter);
        Assert.Contains(
            handler.LastRequest!.Headers.Accept,
            value => value.MediaType == "application/json");
    }

    private static (NtopngClient Client, StubHttpMessageHandler Handler) CreateClient(
        string body,
        HttpStatusCode statusCode = HttpStatusCode.OK,
        string mediaType = "application/json")
    {
        var handler = new StubHttpMessageHandler(_ => new HttpResponseMessage(statusCode)
        {
            Content = new StringContent(body, Encoding.UTF8, mediaType),
        });
        var http = new HttpClient(handler)
        {
            BaseAddress = new Uri(Options.BaseUrl.TrimEnd('/') + "/"),
        };
        var client = new NtopngClient(
            http,
            Microsoft.Extensions.Options.Options.Create(Options),
            NullLogger<NtopngClient>.Instance);
        return (client, handler);
    }
}

internal sealed class StubHttpMessageHandler : HttpMessageHandler
{
    private readonly Func<HttpRequestMessage, HttpResponseMessage> _responder;

    public StubHttpMessageHandler(
        Func<HttpRequestMessage, HttpResponseMessage> responder)
    {
        _responder = responder;
    }

    public HttpRequestMessage? LastRequest { get; private set; }

    public string LastRequestUri => LastRequest?.RequestUri?.ToString() ?? string.Empty;

    protected override Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request,
        CancellationToken cancellationToken)
    {
        LastRequest = request;
        return Task.FromResult(_responder(request));
    }
}
