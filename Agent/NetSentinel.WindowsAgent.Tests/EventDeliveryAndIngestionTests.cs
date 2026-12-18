using System.Net;
using System.Net.Sockets;
using System.Text;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging.Abstractions;
using NetSentinel.WindowsAgent.Configuration;
using NetSentinel.WindowsAgent.Delivery;
using NetSentinel.WindowsAgent.Events;
using NetSentinel.WindowsAgent.Health;
using NetSentinel.WindowsAgent.Hosting;
using NetSentinel.WindowsAgent.Queue;

namespace NetSentinel.WindowsAgent.Tests;

public sealed class EventDeliveryAndIngestionTests
{
    private sealed class StubSecretProvider(string apiKey) : IAgentSecretProvider
    {
        public string? GetApiKey() => apiKey;
    }

    private static AgentOptions CreateOptions(string dataRoot, string baseUrl)
    {
        var options = TestOptions.Agent();
        options.DataRoot = dataRoot;
        options.StateDirectory = "Agent";
        options.Queue.Path = "Agent\\outbox.db";
        options.Logging.FilePath = "Agent\\logs\\agent.log";
        options.Backend.ApiKeyProtectedFile = "Agent\\ids-api-key.bin";
        options.Backend.BaseUrl = baseUrl;
        options.Backend.AllowHttpOnLoopback = true;
        options.Backend.BaseRetryDelaySeconds = 1;
        options.Backend.MaxRetryDelaySeconds = 2;
        options.Backend.RequestTimeoutSeconds = 5;
        options.EvePollIntervalMilliseconds = 100;
        options.Suricata.ConfigPath = "Suricata\\suricata.yaml";
        options.Suricata.RulesDirectory = "Suricata\\rules";
        options.Suricata.LogDirectory = "Suricata\\logs";
        options.Suricata.EveJsonPath = "Suricata\\logs\\eve.json";
        options.Suricata.PidFilePath = "Suricata\\suricata.pid";
        options.Suricata.StartFromBeginningOnFirstRun = true;
        return options;
    }

    private static async Task RespondOnceAsync(
        TcpListener listener,
        int statusCode,
        string jsonBody,
        CancellationToken ct)
    {
        using var tcp = await listener.AcceptTcpClientAsync(ct);
        using var stream = tcp.GetStream();
        var buffer = new byte[16384];
        var total = 0;
        var headerEnd = -1;
        var contentLength = 0;

        while (total < buffer.Length)
        {
            var read = await stream.ReadAsync(buffer.AsMemory(total), ct);
            if (read == 0) break;
            total += read;
            var text = Encoding.ASCII.GetString(buffer, 0, total);
            headerEnd = text.IndexOf("\r\n\r\n", StringComparison.Ordinal);
            if (headerEnd >= 0)
            {
                foreach (var line in text[..headerEnd].Split("\r\n"))
                {
                    if (line.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase))
                    {
                        int.TryParse(line["Content-Length:".Length..].Trim(), out contentLength);
                    }
                }
                var bodyRead = total - (headerEnd + 4);
                while (bodyRead < contentLength)
                {
                    var more = await stream.ReadAsync(buffer, ct);
                    if (more == 0) break;
                    bodyRead += more;
                }
                break;
            }
        }

        var bodyBytes = Encoding.UTF8.GetBytes(jsonBody);
        var headerBytes = Encoding.ASCII.GetBytes(
            $"HTTP/1.1 {statusCode} OK\r\nContent-Type: application/json\r\nContent-Length: {bodyBytes.Length}\r\nConnection: close\r\n\r\n");
        await stream.WriteAsync(headerBytes, ct);
        await stream.WriteAsync(bodyBytes, ct);
        await stream.FlushAsync(ct);
    }

    [Fact]
    public async Task DeliveryService_RetainsPendingEventsDuringOutageAndDrainsOnRecovery()
    {
        using var temp = new TempDirectory();
        var dataRoot = temp.File("root");
        var installDir = temp.File("install");
        Directory.CreateDirectory(installDir);

        int port;
        using (var probe = new TcpListener(IPAddress.Loopback, 0))
        {
            probe.Start();
            port = ((IPEndPoint)probe.LocalEndpoint).Port;
        }

        var options = CreateOptions(dataRoot, $"http://127.0.0.1:{port}");
        var paths = AgentPathResolver.ResolveAndApply(options, installDir);
        AgentPathResolver.PrepareDirectories(paths);

        var wrapped = TestOptions.Wrapped(options);
        var queue = new SqliteEventQueue(wrapped, NullLogger<SqliteEventQueue>.Instance);
        await queue.EnqueueAsync(new[]
        {
            TestEvents.Pending("outage-fp-1", sourcePort: 1001),
            TestEvents.Pending("outage-fp-2", sourcePort: 1002)
        });

        using var backend = new BackendClient(
            new StubSecretProvider("test-key-1234567890"),
            wrapped,
            NullLogger<BackendClient>.Instance);
        var state = new AgentState();
        var service = new EventDeliveryService(
            wrapped,
            queue,
            backend,
            state,
            NullLogger<EventDeliveryService>.Instance);

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        await service.StartAsync(cts.Token);

        // Wait briefly while backend is offline; pending events must remain durable.
        await Task.Delay(700, cts.Token);
        var duringOutage = await queue.GetStatsAsync(cts.Token);
        Assert.Equal(2L, duringOutage.Pending);
        Assert.Equal(0L, duringOutage.Delivered);

        // Now start backend listener on the same port and accept batch.
        using var listener = new TcpListener(IPAddress.Loopback, port);
        listener.Start();
        await RespondOnceAsync(
            listener,
            200,
            "{\"accepted\":2,\"alertsStored\":2,\"duplicates\":0,\"ignored\":0,\"rejected\":[],\"receivedAtUtc\":\"2026-11-26T00:00:00Z\"}",
            cts.Token);

        var deadline = DateTimeOffset.UtcNow.AddSeconds(6);
        QueueStats afterRecovery;
        do
        {
            afterRecovery = await queue.GetStatsAsync(cts.Token);
            if (afterRecovery.Pending == 0 && afterRecovery.Delivered == 2) break;
            await Task.Delay(100, cts.Token);
        } while (DateTimeOffset.UtcNow < deadline);

        await cts.CancelAsync();
        await service.StopAsync(CancellationToken.None);

        Assert.Equal(0L, afterRecovery.Pending);
        Assert.Equal(2L, afterRecovery.Delivered);
        Assert.True(state.BackendConnected);
    }

    [Fact]
    public async Task DeliveryService_DeadLettersPermanentRejectionsAndAllowsReprocessing()
    {
        using var temp = new TempDirectory();
        var dataRoot = temp.File("root");
        var installDir = temp.File("install");
        Directory.CreateDirectory(installDir);

        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var options = CreateOptions(dataRoot, $"http://127.0.0.1:{port}");
        var paths = AgentPathResolver.ResolveAndApply(options, installDir);
        AgentPathResolver.PrepareDirectories(paths);

        var wrapped = TestOptions.Wrapped(options);
        var queue = new SqliteEventQueue(wrapped, NullLogger<SqliteEventQueue>.Instance);
        await queue.EnqueueAsync(new[] { TestEvents.Pending("invalid-fp-1") });

        using var backend = new BackendClient(
            new StubSecretProvider("test-key-1234567890"),
            wrapped,
            NullLogger<BackendClient>.Instance);
        var state = new AgentState();
        var service = new EventDeliveryService(
            wrapped,
            queue,
            backend,
            state,
            NullLogger<EventDeliveryService>.Instance);

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        await service.StartAsync(cts.Token);

        await RespondOnceAsync(
            listener,
            400,
            "{\"message\":\"sourceIp is not a valid IP address.\"}",
            cts.Token);

        var deadline = DateTimeOffset.UtcNow.AddSeconds(5);
        QueueStats stats;
        do
        {
            stats = await queue.GetStatsAsync(cts.Token);
            if (stats.DeadLetter == 1) break;
            await Task.Delay(100, cts.Token);
        } while (DateTimeOffset.UtcNow < deadline);

        Assert.Equal(0L, stats.Pending);
        Assert.Equal(1L, stats.DeadLetter);

        // Verify original payload and diagnostic error are preserved in SQLite, then reprocess.
        await using (var conn = new SqliteConnection($"Data Source={paths.QueuePath};Pooling=False"))
        {
            await conn.OpenAsync(cts.Token);
            await using var readCmd = conn.CreateCommand();
            readCmd.CommandText = "SELECT Payload, LastError FROM Outbox WHERE Fingerprint = 'invalid-fp-1';";
            await using var rdr = await readCmd.ExecuteReaderAsync(cts.Token);
            Assert.True(await rdr.ReadAsync(cts.Token));
            Assert.Contains("10.0.0.5", rdr.GetString(0));
            Assert.Contains("sourceIp is not a valid IP address", rdr.GetString(1));
        }

        // Reprocess dead letter by resetting status=0 and responding 200.
        await using (var conn = new SqliteConnection($"Data Source={paths.QueuePath};Pooling=False"))
        {
            await conn.OpenAsync(cts.Token);
            await using var requeue = conn.CreateCommand();
            requeue.CommandText = "UPDATE Outbox SET Status = 0, NextAttemptAt = '2000-01-01T00:00:00Z' WHERE Status = 2;";
            await requeue.ExecuteNonQueryAsync(cts.Token);
        }

        await RespondOnceAsync(
            listener,
            200,
            "{\"accepted\":1,\"alertsStored\":1,\"duplicates\":0,\"ignored\":0,\"rejected\":[],\"receivedAtUtc\":\"2026-11-26T00:00:00Z\"}",
            cts.Token);

        deadline = DateTimeOffset.UtcNow.AddSeconds(5);
        do
        {
            stats = await queue.GetStatsAsync(cts.Token);
            if (stats.Delivered == 1) break;
            await Task.Delay(100, cts.Token);
        } while (DateTimeOffset.UtcNow < deadline);

        await cts.CancelAsync();
        await service.StopAsync(CancellationToken.None);

        Assert.Equal(0L, stats.DeadLetter);
        Assert.Equal(1L, stats.Delivered);
    }

    [Fact]
    public async Task IngestionService_DoesNotAdvanceCheckpointWhenQueueCapacityReached()
    {
        using var temp = new TempDirectory();
        var dataRoot = temp.File("root");
        var installDir = temp.File("install");
        Directory.CreateDirectory(installDir);

        var options = CreateOptions(dataRoot, "https://localhost:7264");
        options.Queue.MaxPendingEvents = 100;
        var paths = AgentPathResolver.ResolveAndApply(options, installDir);
        AgentPathResolver.PrepareDirectories(paths);

        var wrapped = TestOptions.Wrapped(options);
        var queue = new SqliteEventQueue(wrapped, NullLogger<SqliteEventQueue>.Instance);

        // Fill queue to exact capacity (100).
        await queue.EnqueueAsync(
            Enumerable.Range(0, 100)
                .Select(i => TestEvents.Pending($"cap-{i}", sourcePort: 2000 + i))
                .ToList());

        await File.WriteAllTextAsync(paths.EveJsonPath, TestEvents.AlertJson.Trim() + "\n");

        using var reader = new EveJsonReader(wrapped, NullLogger<EveJsonReader>.Instance);
        var state = new AgentState();
        var ingestion = new EveIngestionService(
            wrapped,
            reader,
            queue,
            state,
            NullLogger<EveIngestionService>.Instance);

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        await ingestion.StartAsync(cts.Token);

        // Give ingestion time to hit capacity guard.
        await Task.Delay(500, cts.Token);

        var statsAtCap = await queue.GetStatsAsync(cts.Token);
        Assert.Equal(100L, statsAtCap.Pending);
        Assert.Equal(0L, reader.Position);

        // Drain 1 event -> ingestion must resume, enqueue the waiting alert, and advance checkpoint.
        var one = await queue.GetPendingAsync(1, cts.Token);
        await queue.MarkDeliveredAsync(new[] { one[0].Id }, cts.Token);

        var deadline = DateTimeOffset.UtcNow.AddSeconds(8);
        while (DateTimeOffset.UtcNow < deadline)
        {
            if (reader.Position > 0) break;
            await Task.Delay(100, cts.Token);
        }

        await cts.CancelAsync();
        await ingestion.StopAsync(CancellationToken.None);

        Assert.True(reader.Position > 0);
        var afterDrain = await queue.GetStatsAsync(CancellationToken.None);
        Assert.Equal(100L, afterDrain.Pending);
        Assert.Equal(1L, afterDrain.Delivered);
    }
}
