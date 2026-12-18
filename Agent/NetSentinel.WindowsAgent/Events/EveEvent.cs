using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace NetSentinel.WindowsAgent.Events;

public sealed class AgentAlert
{
    public long? Gid { get; set; }

    public long? SignatureId { get; set; }

    public long? Rev { get; set; }

    public string? Signature { get; set; }

    public string? Category { get; set; }

    public int? Severity { get; set; }

    public string? Action { get; set; }
}

/// <summary>
/// Agent-side normalized event matching the backend /api/ids/events contract.
/// </summary>
public sealed class AgentEvent
{
    public string? EventId { get; set; }

    public string? Fingerprint { get; set; }

    public string EventType { get; set; } = "alert";

    public string? Timestamp { get; set; }

    public string? FlowId { get; set; }

    public string? CommunityId { get; set; }

    public string? SourceIp { get; set; }

    public int? SourcePort { get; set; }

    public string? DestinationIp { get; set; }

    public int? DestinationPort { get; set; }

    public string? Protocol { get; set; }

    public string? ApplicationProtocol { get; set; }

    public string? InInterface { get; set; }

    public string? OutInterface { get; set; }

    public AgentAlert? Alert { get; set; }

    public string? RawEvent { get; set; }
}

public sealed record EveAlert(
    long? Gid,
    long? SignatureId,
    long? Rev,
    string? Signature,
    string? Category,
    int? Severity,
    string? Action);

public sealed record EveEvent(
    string EventType,
    string Timestamp,
    long? FlowId,
    string? CommunityId,
    string? SourceIp,
    int? SourcePort,
    string? DestinationIp,
    int? DestinationPort,
    string? Protocol,
    string? ApplicationProtocol,
    string? InInterface,
    string? OutInterface,
    EveAlert? Alert,
    long? KernelPackets,
    long? KernelDrops,
    long? DecoderPackets,
    long? UptimeSeconds,
    string RawJson)
{
    public AgentEvent ToAgentEvent(
        string sensorId,
        string engine)
    {
        var source = NormalizeIp(SourceIp);
        var destination = NormalizeIp(DestinationIp);

        var agentEvent = new AgentEvent
        {
            EventType = EventType,
            Timestamp = Timestamp,
            FlowId = FlowId?.ToString(CultureInfo.InvariantCulture),
            CommunityId = CommunityId,
            SourceIp = source,
            SourcePort = SourcePort,
            DestinationIp = destination,
            DestinationPort = DestinationPort,
            Protocol = Protocol,
            ApplicationProtocol = ApplicationProtocol,
            InInterface = InInterface,
            OutInterface = OutInterface,
            Alert = Alert == null
                ? null
                : new AgentAlert
                {
                    Gid = Alert.Gid,
                    SignatureId = Alert.SignatureId,
                    Rev = Alert.Rev,
                    Signature = Alert.Signature,
                    Category = Alert.Category,
                    Severity = Alert.Severity,
                    Action = Alert.Action
                },
            RawEvent = RawJson
        };

        if (Alert != null &&
            EventIdentity.TryParseTimestamp(Timestamp, out var timestamp))
        {
            agentEvent.Fingerprint = EventIdentity.Compute(
                sensorId,
                engine,
                timestamp,
                EventType,
                agentEvent.FlowId,
                CommunityId,
                source,
                SourcePort,
                destination,
                DestinationPort,
                Protocol,
                Alert.SignatureId,
                Alert.Rev);
        }

        return agentEvent;
    }

    private static string? NormalizeIp(string? value) =>
        !string.IsNullOrWhiteSpace(value) &&
        IPAddress.TryParse(value, out var address)
            ? address.ToString()
            : value;
}

public static class EveEventFactory
{
    private const int MaxRawJsonLength = 65_536;

    public static bool TryParse(
        string line,
        out EveEvent? result,
        out string? error)
    {
        result = null;
        error = null;

        if (string.IsNullOrWhiteSpace(line))
        {
            error = "Empty line.";
            return false;
        }

        try
        {
            using var document = JsonDocument.Parse(
                line,
                new JsonDocumentOptions
                {
                    MaxDepth = 32
                });

            var root = document.RootElement;

            if (root.ValueKind != JsonValueKind.Object)
            {
                error = "EVE line is not a JSON object.";
                return false;
            }

            var eventType = GetString(root, "event_type");
            var timestamp = GetString(root, "timestamp");

            if (string.IsNullOrWhiteSpace(eventType))
            {
                error = "EVE line has no event_type.";
                return false;
            }

            if (string.IsNullOrWhiteSpace(timestamp))
            {
                error = "EVE line has no timestamp.";
                return false;
            }

            EveAlert? alert = null;

            if (root.TryGetProperty("alert", out var alertElement) &&
                alertElement.ValueKind == JsonValueKind.Object)
            {
                alert = new EveAlert(
                    GetLong(alertElement, "gid"),
                    GetLong(alertElement, "signature_id"),
                    GetLong(alertElement, "rev"),
                    GetString(alertElement, "signature"),
                    GetString(alertElement, "category"),
                    GetInt(alertElement, "severity"),
                    GetString(alertElement, "action"));
            }

            long? kernelPackets = null;
            long? kernelDrops = null;
            long? decoderPackets = null;
            long? uptime = null;

            if (root.TryGetProperty("stats", out var stats) &&
                stats.ValueKind == JsonValueKind.Object)
            {
                uptime = GetLong(stats, "uptime");

                if (stats.TryGetProperty("capture", out var capture) &&
                    capture.ValueKind == JsonValueKind.Object)
                {
                    kernelPackets = GetLong(capture, "kernel_packets");
                    kernelDrops = GetLong(capture, "kernel_drops");
                }

                if (stats.TryGetProperty("decoder", out var decoder) &&
                    decoder.ValueKind == JsonValueKind.Object)
                {
                    decoderPackets = GetLong(decoder, "pkts");
                }
            }

            result = new EveEvent(
                eventType.Trim().ToLowerInvariant(),
                timestamp,
                GetLong(root, "flow_id"),
                GetString(root, "community_id"),
                GetString(root, "src_ip"),
                GetInt(root, "src_port"),
                GetString(root, "dest_ip"),
                GetInt(root, "dest_port"),
                GetString(root, "proto"),
                GetString(root, "app_proto"),
                GetString(root, "in_iface"),
                GetString(root, "out_iface"),
                alert,
                kernelPackets,
                kernelDrops,
                decoderPackets,
                uptime,
                line.Length <= MaxRawJsonLength
                    ? line
                    : line[..MaxRawJsonLength]);

            return true;
        }
        catch (JsonException ex)
        {
            error = "Invalid JSON: " + ex.Message;
            return false;
        }
    }

    private static string? GetString(
        JsonElement element,
        string name) =>
        element.TryGetProperty(name, out var value) &&
        value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;

    private static long? GetLong(
        JsonElement element,
        string name)
    {
        if (!element.TryGetProperty(name, out var value))
        {
            return null;
        }

        if (value.ValueKind == JsonValueKind.Number &&
            value.TryGetInt64(out var number))
        {
            return number;
        }

        if (value.ValueKind == JsonValueKind.String &&
            long.TryParse(
                value.GetString(),
                NumberStyles.Integer,
                CultureInfo.InvariantCulture,
                out number))
        {
            return number;
        }

        return null;
    }

    private static int? GetInt(
        JsonElement element,
        string name)
    {
        var value = GetLong(element, name);

        return value is >= int.MinValue and <= int.MaxValue
            ? (int)value.Value
            : null;
    }
}

public static class EventIdentity
{
    public static string Compute(
        string sensorId,
        string engine,
        DateTimeOffset timestamp,
        string eventType,
        string? flowId,
        string? communityId,
        string? sourceIp,
        int? sourcePort,
        string? destinationIp,
        int? destinationPort,
        string? protocol,
        long? signatureId,
        long? revision)
    {
        var canonical = string.Join(
            '\n',
            sensorId.Trim().ToLowerInvariant(),
            engine.Trim().ToLowerInvariant(),
            timestamp.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture),
            eventType.Trim().ToLowerInvariant(),
            (flowId ?? string.Empty).Trim(),
            (communityId ?? string.Empty).Trim().ToLowerInvariant(),
            (sourceIp ?? string.Empty).Trim(),
            sourcePort?.ToString(CultureInfo.InvariantCulture) ?? string.Empty,
            (destinationIp ?? string.Empty).Trim(),
            destinationPort?.ToString(CultureInfo.InvariantCulture) ?? string.Empty,
            (protocol ?? string.Empty).Trim().ToLowerInvariant(),
            signatureId?.ToString(CultureInfo.InvariantCulture) ?? string.Empty,
            revision?.ToString(CultureInfo.InvariantCulture) ?? string.Empty);

        return Convert.ToHexString(
                SHA256.HashData(
                    Encoding.UTF8.GetBytes(canonical)))
            .ToLowerInvariant();
    }

    public static bool TryParseTimestamp(
        string? value,
        out DateTimeOffset timestamp)
    {
        timestamp = default;

        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        value = value.Trim();

        if (DateTimeOffset.TryParse(
            value,
            CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal |
            DateTimeStyles.AdjustToUniversal,
            out timestamp))
        {
            return true;
        }

        if (value.Length >= 5)
        {
            var offset = value[^5..];

            if ((offset[0] == '+' || offset[0] == '-') &&
                offset[1..].All(char.IsDigit))
            {
                var normalized = value[..^2] + ":" + value[^2..];

                if (DateTimeOffset.TryParse(
                    normalized,
                    CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeUniversal |
                    DateTimeStyles.AdjustToUniversal,
                    out timestamp))
                {
                    return true;
                }
            }
        }

        return false;
    }
}
