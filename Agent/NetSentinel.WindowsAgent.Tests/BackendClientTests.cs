using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Microsoft.Extensions.Logging.Abstractions;
using NetSentinel.WindowsAgent.Configuration;
using NetSentinel.WindowsAgent.Delivery;
using NetSentinel.WindowsAgent.Health;

namespace NetSentinel.WindowsAgent.Tests;

public sealed class BackendClientTests
{
    private sealed class StubSecretProvider(string? apiKey) : IAgentSecretProvider
    {
        public string? GetApiKey() => apiKey;
    }

    private static AgentHeartbeat SampleHeartbeat() => new()
    {
        SensorId = "test-sensor-01",
        Name = "Test Sensor",
        Status = "Running",
        CaptureStatus = "Capturing",
        MonitoringMode = "HostMonitoring"
    };

    private static X509Certificate2 CreateUntrustedSelfSignedCert()
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest(
            "CN=localhost",
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);

        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName("localhost");
        san.AddIpAddress(IPAddress.Loopback);
        request.CertificateExtensions.Add(san.Build());

        using var ephemeral = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(7));

        return X509CertificateLoader.LoadPkcs12(
            ephemeral.Export(X509ContentType.Pfx, "test"),
            "test",
            X509KeyStorageFlags.Exportable);
    }

    [Fact]
    public async Task PostHeartbeatAsync_RejectsUntrustedTlsCertificate()
    {
        using var cert = CreateUntrustedSelfSignedCert();
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var serverTask = Task.Run(async () =>
        {
            using var tcp = await listener.AcceptTcpClientAsync(cts.Token);
            using var ssl = new SslStream(tcp.GetStream(), leaveInnerStreamOpen: false);
            try
            {
                await ssl.AuthenticateAsServerAsync(
                    new SslServerAuthenticationOptions
                    {
                        ServerCertificate = cert,
                        ClientCertificateRequired = false
                    },
                    cts.Token);
            }
            catch
            {
                // Expected when the client rejects the untrusted certificate.
            }
        }, cts.Token);

        var options = TestOptions.Agent();
        options.Backend.BaseUrl = $"https://127.0.0.1:{port}";
        options.Backend.RequestTimeoutSeconds = 5;

        using var client = new BackendClient(
            new StubSecretProvider("test-key-1234567890"),
            TestOptions.Wrapped(options),
            NullLogger<BackendClient>.Instance);

        var result = await client.PostHeartbeatAsync(SampleHeartbeat(), cts.Token);

        Assert.Equal(BackendCallKind.Unreachable, result.Kind);
        Assert.False(result.IsSuccess);
        await serverTask;
    }

    [Fact]
    public async Task PostHeartbeatAsync_ReportsUnreachableWhenConnectionRefused()
    {
        int unusedPort;
        using (var probe = new TcpListener(IPAddress.Loopback, 0))
        {
            probe.Start();
            unusedPort = ((IPEndPoint)probe.LocalEndpoint).Port;
        }

        var options = TestOptions.Agent();
        options.Backend.BaseUrl = $"http://127.0.0.1:{unusedPort}";
        options.Backend.AllowHttpOnLoopback = true;
        options.Backend.RequestTimeoutSeconds = 5;

        using var client = new BackendClient(
            new StubSecretProvider("test-key-1234567890"),
            TestOptions.Wrapped(options),
            NullLogger<BackendClient>.Instance);

        var result = await client.PostHeartbeatAsync(
            SampleHeartbeat(),
            CancellationToken.None);

        Assert.Equal(BackendCallKind.Unreachable, result.Kind);
        Assert.Null(result.StatusCode);
    }

    [Fact]
    public async Task PostHeartbeatAsync_ReportsTimeoutAsUnreachable()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var serverTask = Task.Run(async () =>
        {
            using var tcp = await listener.AcceptTcpClientAsync(cts.Token);
            await Task.Delay(TimeSpan.FromSeconds(7), cts.Token);
        }, cts.Token);

        var options = TestOptions.Agent();
        options.Backend.BaseUrl = $"http://127.0.0.1:{port}";
        options.Backend.AllowHttpOnLoopback = true;
        options.Backend.RequestTimeoutSeconds = 1; // Clamped to min 5s in BackendClient.

        // Cancel caller token after 300ms? No, BackendClient distinguishes caller cancel from timeout.
        // Wait for the 5s internal request timeout to trigger.
        using var client = new BackendClient(
            new StubSecretProvider("test-key-1234567890"),
            TestOptions.Wrapped(options),
            NullLogger<BackendClient>.Instance);

        var result = await client.PostHeartbeatAsync(
            SampleHeartbeat(),
            CancellationToken.None);

        Assert.Equal(BackendCallKind.Unreachable, result.Kind);
        Assert.Contains("timed out", result.Message, StringComparison.OrdinalIgnoreCase);

        await cts.CancelAsync();
        try { await serverTask; } catch { }
    }

    [Theory]
    [InlineData(200, "{\"serverTimeUtc\":\"2026-11-26T00:00:00Z\",\"remoteControlEnabled\":true,\"message\":\"ok\"}", BackendCallKind.Success)]
    [InlineData(401, "{\"message\":\"Invalid IDS Agent API key.\"}", BackendCallKind.AuthenticationFailure)]
    [InlineData(403, "{\"message\":\"Forbidden.\"}", BackendCallKind.AuthenticationFailure)]
    [InlineData(400, "{\"message\":\"Invalid batch.\"}", BackendCallKind.PermanentFailure)]
    [InlineData(422, "{\"message\":\"Unprocessable.\"}", BackendCallKind.PermanentFailure)]
    [InlineData(429, "{\"message\":\"Too many requests.\"}", BackendCallKind.RetryableFailure)]
    [InlineData(500, "{\"message\":\"Server error.\"}", BackendCallKind.RetryableFailure)]
    public async Task PostHeartbeatAsync_MapsHttpStatusCodesCorrectly(
        int statusCode,
        string responseJson,
        BackendCallKind expectedKind)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        string? receivedHeader = null;

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var serverTask = Task.Run(async () =>
        {
            using var tcp = await listener.AcceptTcpClientAsync(cts.Token);
            using var stream = tcp.GetStream();
            var buffer = new byte[8192];
            var total = 0;
            while (total < buffer.Length)
            {
                var read = await stream.ReadAsync(buffer.AsMemory(total), cts.Token);
                if (read == 0) break;
                total += read;
                var text = Encoding.ASCII.GetString(buffer, 0, total);
                var headerEnd = text.IndexOf("\r\n\r\n", StringComparison.Ordinal);
                if (headerEnd >= 0)
                {
                    foreach (var line in text[..headerEnd].Split("\r\n"))
                    {
                        if (line.StartsWith("X-Ids-Api-Key:", StringComparison.OrdinalIgnoreCase))
                        {
                            receivedHeader = line["X-Ids-Api-Key:".Length..].Trim();
                        }
                    }

                    // Drain Content-Length if present.
                    var contentLength = 0;
                    foreach (var line in text[..headerEnd].Split("\r\n"))
                    {
                        if (line.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase))
                        {
                            int.TryParse(line["Content-Length:".Length..].Trim(), out contentLength);
                        }
                    }

                    var bodyAlreadyRead = total - (headerEnd + 4);
                    while (bodyAlreadyRead < contentLength)
                    {
                        var more = await stream.ReadAsync(buffer, cts.Token);
                        if (more == 0) break;
                        bodyAlreadyRead += more;
                    }
                    break;
                }
            }

            var bodyBytes = Encoding.UTF8.GetBytes(responseJson);
            var headers =
                $"HTTP/1.1 {statusCode} Test\r\n" +
                "Content-Type: application/json\r\n" +
                $"Content-Length: {bodyBytes.Length}\r\n" +
                "Connection: close\r\n\r\n";

            var headerBytes = Encoding.ASCII.GetBytes(headers);
            await stream.WriteAsync(headerBytes, cts.Token);
            await stream.WriteAsync(bodyBytes, cts.Token);
            await stream.FlushAsync(cts.Token);
        }, cts.Token);

        var options = TestOptions.Agent();
        options.Backend.BaseUrl = $"http://127.0.0.1:{port}";
        options.Backend.AllowHttpOnLoopback = true;
        options.Backend.RequestTimeoutSeconds = 5;

        const string expectedKey = "super-secret-ids-key-value";
        using var client = new BackendClient(
            new StubSecretProvider(expectedKey),
            TestOptions.Wrapped(options),
            NullLogger<BackendClient>.Instance);

        var result = await client.PostHeartbeatAsync(SampleHeartbeat(), cts.Token);

        await serverTask;

        Assert.Equal(expectedKind, result.Kind);
        Assert.Equal(statusCode, result.StatusCode);
        Assert.Equal(expectedKey, receivedHeader);
    }
}
