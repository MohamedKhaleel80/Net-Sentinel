using NetSentinel.WindowsAgent.Events;

namespace NetSentinel.WindowsAgent.Tests;

public sealed class EveEventTests
{
    [Fact]
    public void TryParse_AlertEvent_MapsEveryField()
    {
        var parsed = EveEventFactory.TryParse(
            TestEvents.AlertJson,
            out var evt,
            out var error);

        Assert.True(parsed, error);
        Assert.NotNull(evt);
        Assert.Equal("alert", evt.EventType);
        Assert.Equal("2024-01-02T03:04:05.123456+0000", evt.Timestamp);
        Assert.Equal(123456789, evt.FlowId);
        Assert.Equal(@"\Device\NPF_{ABC}", evt.InInterface);
        Assert.Equal("10.0.0.5", evt.SourceIp);
        Assert.Equal(54321, evt.SourcePort);
        Assert.Equal("192.168.1.10", evt.DestinationIp);
        Assert.Equal(443, evt.DestinationPort);
        Assert.Equal("TCP", evt.Protocol);
        Assert.Equal("tls", evt.ApplicationProtocol);
        Assert.Equal("1:abc", evt.CommunityId);
        Assert.NotNull(evt.Alert);
        Assert.Equal(2027865, evt.Alert.SignatureId);
        Assert.Equal(3, evt.Alert.Rev);
        Assert.Equal(2, evt.Alert.Severity);
        Assert.Equal("ET POLICY Test Signature", evt.Alert.Signature);
        Assert.Equal(
            "Potential Corporate Privacy Violation",
            evt.Alert.Category);
    }

    [Fact]
    public void TryParse_StatsEvent_ExtractsCaptureCounters()
    {
        const string json =
            """
            {"timestamp":"2024-01-02T03:04:05.000000+0000","event_type":"stats","stats":{"uptime":120,"capture":{"kernel_packets":1500,"kernel_drops":7},"decoder":{"pkts":1490}}}
            """;

        Assert.True(EveEventFactory.TryParse(json, out var evt, out var error), error);

        Assert.NotNull(evt);
        Assert.Equal(120, evt.UptimeSeconds);
        Assert.Equal(1500, evt.KernelPackets);
        Assert.Equal(7, evt.KernelDrops);
        Assert.Equal(1490, evt.DecoderPackets);
        Assert.Null(evt.Alert);
    }

    [Theory]
    [InlineData("not json")]
    [InlineData("[]")]
    [InlineData("""{"timestamp":"2024-01-02T03:04:05Z"}""")]
    [InlineData("""{"event_type":"alert"}""")]
    [InlineData("")]
    public void TryParse_RejectsMalformedOrIncompleteLines(string line)
    {
        Assert.False(EveEventFactory.TryParse(line, out var evt, out var error));
        Assert.Null(evt);
        Assert.False(string.IsNullOrWhiteSpace(error));
    }

    [Fact]
    public void TryParse_LowercasesEventType()
    {
        const string json =
            """{"timestamp":"2024-01-02T03:04:05Z","event_type":"Alert"}""";

        Assert.True(EveEventFactory.TryParse(json, out var evt, out _));
        Assert.Equal("alert", evt!.EventType);
    }

    [Fact]
    public void TryParse_TruncatesOversizedRawJson()
    {
        var padding = new string('a', 70_000);

        var json =
            $$"""{"timestamp":"2024-01-02T03:04:05Z","event_type":"alert","padding":"{{padding}}"}""";

        Assert.True(EveEventFactory.TryParse(json, out var evt, out var error), error);

        Assert.NotNull(evt);
        Assert.Equal(65_536, evt.RawJson.Length);
        Assert.True(json.Length > evt.RawJson.Length);
    }

    [Fact]
    public void ToAgentEvent_NormalizesIpAddresses()
    {
        const string json =
            """{"timestamp":"2024-01-02T03:04:05Z","event_type":"alert","src_ip":"2001:0db8:0000:0000:0000:0000:0000:0001","dest_ip":"10.0.0.5","alert":{"signature_id":1,"rev":1}}""";

        Assert.True(EveEventFactory.TryParse(json, out var evt, out _));

        var agentEvent = evt!.ToAgentEvent("sensor", "suricata");

        Assert.Equal("2001:db8::1", agentEvent.SourceIp);
        Assert.Equal("10.0.0.5", agentEvent.DestinationIp);
    }

    [Fact]
    public void ToAgentEvent_ProducesStableCaseInsensitiveFingerprint()
    {
        Assert.True(EveEventFactory.TryParse(
            TestEvents.AlertJson,
            out var evt,
            out _));

        var first = evt!.ToAgentEvent("Sensor-A", "Suricata");
        var second = evt.ToAgentEvent("sensor-a", "SURICATA");

        Assert.False(string.IsNullOrWhiteSpace(first.Fingerprint));
        Assert.Equal(64, first.Fingerprint!.Length);
        Assert.Equal(first.Fingerprint, second.Fingerprint);
    }

    [Fact]
    public void ToAgentEvent_ChangesFingerprintWhenRevisionChanges()
    {
        Assert.True(EveEventFactory.TryParse(
            TestEvents.AlertJson,
            out var original,
            out _));

        Assert.True(EveEventFactory.TryParse(
            TestEvents.AlertJson.Replace("\"rev\":3", "\"rev\":4"),
            out var revised,
            out _));

        Assert.NotEqual(
            original!.ToAgentEvent("sensor-a", "suricata").Fingerprint,
            revised!.ToAgentEvent("sensor-a", "suricata").Fingerprint);
    }

    [Fact]
    public void ToAgentEvent_LeavesFingerprintEmptyForNonAlertEvents()
    {
        const string json =
            """{"timestamp":"2024-01-02T03:04:05Z","event_type":"flow","src_ip":"10.0.0.1","dest_ip":"10.0.0.2"}""";

        Assert.True(EveEventFactory.TryParse(json, out var evt, out _));

        var agentEvent = evt!.ToAgentEvent("sensor-a", "suricata");

        Assert.Null(agentEvent.Fingerprint);
    }

    [Theory]
    [InlineData("2024-01-02T03:04:05Z", 3)]
    [InlineData("2024-01-02T03:04:05.123456+0000", 3)]
    [InlineData("2024-01-02T03:04:05+0200", 1)]
    [InlineData("2024-01-02T03:04:05-0500", 8)]
    public void TryParseTimestamp_NormalizesSuricataOffsets(
        string value,
        int expectedUtcHour)
    {
        Assert.True(EventIdentity.TryParseTimestamp(value, out var timestamp));
        Assert.Equal(expectedUtcHour, timestamp.UtcDateTime.Hour);
        Assert.Equal(DateTimeOffset.UtcNow.Offset, timestamp.Offset);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("not-a-timestamp")]
    public void TryParseTimestamp_RejectsInvalidValues(string? value)
    {
        Assert.False(EventIdentity.TryParseTimestamp(value, out _));
    }
}
