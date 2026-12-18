using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NetSentinel.WindowsAgent.Configuration;
using NetSentinel.WindowsAgent.Events;
using NetSentinel.WindowsAgent.Queue;

namespace NetSentinel.WindowsAgent.Tests;

internal sealed class TempDirectory : IDisposable
{
    public TempDirectory()
    {
        Path = System.IO.Path.Combine(
            System.IO.Path.GetTempPath(),
            "NetSentinelAgentTests",
            Guid.NewGuid().ToString("N"));

        Directory.CreateDirectory(Path);
    }

    public string Path { get; }

    public string File(string name) =>
        System.IO.Path.Combine(Path, name);

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();

        try
        {
            if (Directory.Exists(Path))
            {
                Directory.Delete(Path, recursive: true);
            }
        }
        catch (IOException)
        {
            // Test cleanup is best effort.
        }
        catch (UnauthorizedAccessException)
        {
            // Test cleanup is best effort.
        }
    }
}

internal static class TestOptions
{
    public static AgentOptions Agent(
        string? queuePath = null,
        string? stateDirectory = null)
    {
        var options = new AgentOptions
        {
            SensorId = "test-sensor-01",
            Name = "Test Sensor",
            MonitoringMode = "HostMonitoring",
            StateDirectory = stateDirectory ?? "%TEMP%\\NetSentinelAgentTests\\state",
            Backend = new BackendOptions
            {
                BaseUrl = "https://localhost:7150"
            }
        };

        if (queuePath != null)
        {
            options.Queue.Path = queuePath;
        }

        return options;
    }

    public static IOptions<AgentOptions> Wrapped(AgentOptions options) =>
        Options.Create(options);
}

internal static class TestEvents
{
    public const string AlertJson =
        """
        {"timestamp":"2024-01-02T03:04:05.123456+0000","flow_id":123456789,"in_iface":"\\Device\\NPF_{ABC}","event_type":"alert","src_ip":"10.0.0.5","src_port":54321,"dest_ip":"192.168.1.10","dest_port":443,"proto":"TCP","app_proto":"tls","community_id":"1:abc","alert":{"action":"allowed","gid":1,"signature_id":2027865,"rev":3,"signature":"ET POLICY Test Signature","category":"Potential Corporate Privacy Violation","severity":2}}
        """;

    public static PendingEvent Pending(
        string fingerprint,
        DateTimeOffset? occurredAt = null,
        int? sourcePort = 1234) =>
        new(
            fingerprint,
            "alert",
            occurredAt ?? DateTimeOffset.UtcNow,
            new AgentEvent
            {
                EventType = "alert",
                Fingerprint = fingerprint,
                Timestamp = (occurredAt ?? DateTimeOffset.UtcNow)
                    .ToString("O"),
                SourceIp = "10.0.0.5",
                SourcePort = sourcePort,
                DestinationIp = "192.168.1.10",
                DestinationPort = 443,
                Protocol = "TCP"
            });

    public static SqliteEventQueue Queue(
        AgentOptions options) =>
        new(
            TestOptions.Wrapped(options),
            NullLogger<SqliteEventQueue>.Instance);
}
