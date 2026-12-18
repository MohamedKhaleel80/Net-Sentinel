using NetSentinel.WindowsAgent.Events;
using NetSentinel.WindowsAgent.Health;
using NetSentinel.WindowsAgent.Network;
using NetSentinel.WindowsAgent.Queue;

namespace NetSentinel.WindowsAgent.Tests;

public sealed class AgentStateTests
{
    private static EveEvent StatsEvent(long packets, long drops) =>
        new(
            "stats",
            DateTimeOffset.UtcNow.ToString("O"),
            null,
            null,
            null,
            null,
            null,
            null,
            null,
            null,
            null,
            null,
            null,
            packets,
            drops,
            packets,
            60,
            "{}");

    private static EngineSnapshot RunningEngine() =>
        new(
            "Running",
            "8.0.8",
            1234,
            DateTimeOffset.UtcNow,
            "if-1",
            "Wi-Fi",
            true,
            null,
            null,
            0);

    [Fact]
    public void BuildHeartbeat_ReportsDegradedUntilCaptureEvidenceExists()
    {
        var state = new AgentState();
        var options = TestOptions.Agent();

        state.SetEngine(RunningEngine());
        state.RecordDelivered(5);

        var heartbeat = state.BuildHeartbeat(
            options,
            Array.Empty<NetworkInterfaceSnapshot>(),
            new QueueStats(2, 0, 0, 1000, 4096, null));

        Assert.Equal("Degraded", heartbeat.Status);
        Assert.Equal("NoCaptureEvidence", heartbeat.CaptureStatus);
        Assert.Equal("suricata", heartbeat.Engine);
        Assert.Equal("8.0.8", heartbeat.EngineVersion);
        Assert.Equal(2, heartbeat.PendingQueueCount);
        Assert.Equal(1000, heartbeat.QueueCapacity);
        Assert.Equal(5, heartbeat.DeliveredEventCount);
    }

    [Fact]
    public void RecordEvent_UpdatesCaptureEvidenceAndPacketCounters()
    {
        var state = new AgentState();
        state.SetEngine(RunningEngine());

        state.RecordEvent(StatsEvent(1500, 7));

        var heartbeat = state.BuildHeartbeat(
            TestOptions.Agent(),
            Array.Empty<NetworkInterfaceSnapshot>(),
            new QueueStats(0, 0, 0, 1000, 0, null));

        Assert.Equal("Running", heartbeat.Status);
        Assert.Equal("Capturing", heartbeat.CaptureStatus);
        Assert.Equal(1500, heartbeat.PacketsCaptured);
        Assert.Equal(7, heartbeat.CaptureDrops);
        Assert.NotNull(heartbeat.LastCaptureEvidenceAtUtc);
    }

    [Fact]
    public void GetEffectiveStatus_BecomesDegradedWhenEvidenceIsStale()
    {
        var state = new AgentState();
        state.SetEngine(RunningEngine());
        state.RecordEvent(StatsEvent(10, 0));

        var now = DateTimeOffset.UtcNow;

        Assert.Equal("Running", state.GetEffectiveStatus(now));
        Assert.Equal(
            "Degraded",
            state.GetEffectiveStatus(now.AddSeconds(91)));
    }

    [Fact]
    public void BuildHeartbeat_MapsSelectedInterfaceAndEnumeratedAdapters()
    {
        var state = new AgentState();
        var options = TestOptions.Agent();

        var selected = new NetworkInterfaceSnapshot(
            "adapter-id",
            "Test Wi-Fi",
            "Test Wireless Adapter",
            "AA:BB:CC:DD:EE:FF",
            "Wireless80211",
            "Up",
            866_000_000,
            new[] { "192.168.1.20" },
            Array.Empty<string>(),
            true,
            true);

        state.SetInterface(selected);

        var heartbeat = state.BuildHeartbeat(
            options,
            new[] { selected },
            new QueueStats(0, 0, 0, 1000, 0, null));

        Assert.Equal(@"\Device\NPF_adapter-id", heartbeat.SelectedInterfaceId);
        Assert.Equal("Test Wi-Fi", heartbeat.SelectedInterfaceName);
        Assert.Equal(@"\Device\NPF_adapter-id", heartbeat.CaptureInterface);
        Assert.Single(heartbeat.Interfaces);
        Assert.Equal(@"\Device\NPF_adapter-id", heartbeat.Interfaces[0].Id);
        Assert.True(heartbeat.Interfaces[0].IsUp);
        Assert.True(heartbeat.Interfaces[0].SupportsCapture);
    }

    [Fact]
    public void ClearError_OnlyClearsMatchingSource()
    {
        var state = new AgentState();

        state.ReportError("Backend", "unreachable");
        state.ClearError("Queue");

        var heartbeat = state.BuildHeartbeat(
            TestOptions.Agent(),
            Array.Empty<NetworkInterfaceSnapshot>(),
            new QueueStats(0, 0, 0, 1000, 0, null));

        Assert.Contains("Backend", heartbeat.LastError);

        state.ClearError("Backend");

        heartbeat = state.BuildHeartbeat(
            TestOptions.Agent(),
            Array.Empty<NetworkInterfaceSnapshot>(),
            new QueueStats(0, 0, 0, 1000, 0, null));

        Assert.Null(heartbeat.LastError);
        Assert.Null(heartbeat.LastErrorAtUtc);
    }

    [Fact]
    public void RecordDelivered_AccumulatesPositiveCountsOnly()
    {
        var state = new AgentState();

        state.RecordDelivered(3);
        state.RecordDelivered(0);
        state.RecordDelivered(-2);
        state.RecordDelivered(4);

        var heartbeat = state.BuildHeartbeat(
            TestOptions.Agent(),
            Array.Empty<NetworkInterfaceSnapshot>(),
            new QueueStats(0, 0, 7, 1000, 0, null));

        Assert.Equal(7, heartbeat.DeliveredEventCount);
    }
}
