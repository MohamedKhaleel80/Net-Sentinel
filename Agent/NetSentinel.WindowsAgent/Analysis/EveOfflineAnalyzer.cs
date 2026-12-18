using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;

namespace NetSentinel.WindowsAgent.Analysis;

public sealed class EveAnalysisOptions
{
    public int MaxFindings { get; set; } = 500;

    public long MaxEveBytes { get; set; } = 256L * 1024 * 1024;

    public int MaxNames { get; set; } = 50;

    public int MaxTalkers { get; set; } = 20;
}

/// <summary>
/// Streams the isolated offline EVE log and projects it onto a bounded,
/// payload-free result contract. Raw EVE lines are never retained or uploaded.
/// </summary>
public sealed class EveOfflineAnalyzer
{
    private const int MaxUniqueAddresses = 20_000;
    private const int MaxTrackedTalkers = 5_000;
    private const int MaxTrackedNames = 2_000;

    private readonly ILogger<EveOfflineAnalyzer> _logger;

    public EveOfflineAnalyzer(ILogger<EveOfflineAnalyzer> logger)
    {
        _logger = logger;
    }

    public OfflineAnalysisResult Analyze(
        string evePath,
        string sourceName,
        long sourceSize,
        string sourceSha256,
        string? engineVersion,
        EveAnalysisOptions options)
    {
        var result = new OfflineAnalysisResult
        {
            Engine = "suricata",
            EngineVersion = engineVersion,
            SourceFile = new OfflineAnalysisFile
            {
                Name = sourceName,
                SizeBytes = sourceSize > 0 ? sourceSize : null,
                Sha256 = sourceSha256
            },
            Summary = new OfflineAnalysisSummary()
        };

        if (!File.Exists(evePath))
        {
            result.Notes.Add(
                "Suricata did not produce an EVE log for this capture.");
            return result;
        }

        var flowCount = 0L;
        var dnsCount = 0L;
        var httpCount = 0L;
        var tlsCount = 0L;
        var alertCount = 0L;
        var parsedEvents = 0L;
        var readLimitReached = false;

        long? statsPackets = null;
        long? statsBytes = null;

        DateTimeOffset? firstEvent = null;
        DateTimeOffset? lastEvent = null;

        var uniqueSources = new HashSet<string>(
            StringComparer.OrdinalIgnoreCase);

        var uniqueDestinations = new HashSet<string>(
            StringComparer.OrdinalIgnoreCase);

        var talkers =
            new Dictionary<(string Ip, string Direction), (long Bytes, long Packets)>();

        var dnsNames = new Dictionary<string, long>(
            StringComparer.OrdinalIgnoreCase);

        var httpHosts = new Dictionary<string, long>(
            StringComparer.OrdinalIgnoreCase);

        var tlsNames = new Dictionary<string, long>(
            StringComparer.OrdinalIgnoreCase);

        var findings = new List<OfflineAnalysisFinding>();

        try
        {
            using var stream = new FileStream(
                evePath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite,
                64 * 1024,
                FileOptions.SequentialScan);

            using var reader = new StreamReader(
                stream,
                Encoding.UTF8,
                detectEncodingFromByteOrderMarks: true,
                bufferSize: 64 * 1024);

            string? line;

            while ((line = reader.ReadLine()) != null)
            {
                if (stream.Position > options.MaxEveBytes)
                {
                    readLimitReached = true;
                    break;
                }

                if (string.IsNullOrWhiteSpace(line))
                {
                    continue;
                }

                JsonDocument document;

                try
                {
                    document = JsonDocument.Parse(line);
                }
                catch (JsonException)
                {
                    // A partially written or malformed line is skipped; it
                    // must not abort the whole analysis.
                    continue;
                }

                using (document)
                {
                    var root = document.RootElement;

                    if (root.ValueKind != JsonValueKind.Object)
                    {
                        continue;
                    }

                    parsedEvents++;

                    var eventType = TryGetString(root, "event_type")?
                        .ToLowerInvariant();

                    var timestamp = TryGetTimestamp(root, "timestamp");

                    if (timestamp.HasValue)
                    {
                        if (!firstEvent.HasValue ||
                            timestamp < firstEvent)
                        {
                            firstEvent = timestamp;
                        }

                        if (!lastEvent.HasValue ||
                            timestamp > lastEvent)
                        {
                            lastEvent = timestamp;
                        }
                    }

                    LoadAddresses(root, uniqueSources, uniqueDestinations);

                    switch (eventType)
                    {
                        case "alert":
                            alertCount++;
                            AddFinding(
                                root,
                                timestamp,
                                findings,
                                options.MaxFindings);
                            break;

                        case "flow":
                            flowCount++;
                            AddFlowTalkers(root, talkers);
                            break;

                        case "dns":
                            dnsCount++;
                            AddDnsNames(
                                dnsNames,
                                root,
                                MaxTrackedNames);
                            break;

                        case "http":
                            httpCount++;
                            AddName(
                                httpHosts,
                                TryGetString(
                                    TryGetProperty(root, "http"),
                                    "hostname"),
                                MaxTrackedNames);
                            break;

                        case "tls":
                            tlsCount++;
                            AddName(
                                tlsNames,
                                TryGetString(
                                    TryGetProperty(root, "tls"),
                                    "sni"),
                                MaxTrackedNames);
                            break;

                        case "stats":
                            var decoder = TryGetProperty(
                                root,
                                "stats");

                            decoder = TryGetProperty(decoder, "decoder");

                            var packets = TryGetInt64(decoder, "pkts");
                            var bytes = TryGetInt64(decoder, "bytes");

                            if (packets is > 0)
                            {
                                statsPackets = packets;
                            }

                            if (bytes is > 0)
                            {
                                statsBytes = bytes;
                            }

                            break;
                    }
                }
            }
        }
        catch (Exception exception)
        {
            _logger.LogWarning(
                exception,
                "Reading the offline EVE log failed; partial results are returned.");
            result.Notes.Add(
                "The EVE log could not be read completely. Results are partial.");
        }

        var summary = result.Summary!;
        summary.FlowCount = flowCount;
        summary.DnsCount = dnsCount;
        summary.HttpCount = httpCount;
        summary.TlsCount = tlsCount;
        summary.AlertCount = alertCount;
        summary.UniqueSourceIpCount = uniqueSources.Count;
        summary.UniqueDestinationIpCount = uniqueDestinations.Count;

        result.Findings = findings;
        result.TopTalkers = talkers
            .Select(pair => new OfflineAnalysisTalker
            {
                Ip = pair.Key.Ip,
                Direction = pair.Key.Direction,
                Bytes = pair.Value.Bytes,
                Packets = pair.Value.Packets
            })
            .OrderByDescending(item => item.Bytes)
            .ThenByDescending(item => item.Packets)
            .Take(options.MaxTalkers)
            .ToList();

        result.DnsQueries = MapNames(dnsNames, options.MaxNames);
        result.HttpHosts = MapNames(httpHosts, options.MaxNames);
        result.TlsServerNames = MapNames(tlsNames, options.MaxNames);

        result.Capture = new OfflineAnalysisCapture
        {
            FirstEventAtUtc = firstEvent,
            LastEventAtUtc = lastEvent,
            DurationSeconds = firstEvent.HasValue && lastEvent.HasValue
                ? Math.Max(
                    0,
                    (lastEvent.Value - firstEvent.Value).TotalSeconds)
                : null,
            PacketsAnalyzed = statsPackets,
            BytesAnalyzed = statsBytes
        };

        if (parsedEvents == 0)
        {
            result.Notes.Add(
                "No EVE events were produced by Suricata for this capture.");
        }

        if (alertCount > findings.Count)
        {
            result.Notes.Add(
                $"Only the first {findings.Count} of {alertCount} alerts are included.");
        }

        if (readLimitReached)
        {
            result.Notes.Add(
                "EVE parsing stopped at the configured size limit. Counts are partial.");
        }

        if (uniqueSources.Count >= MaxUniqueAddresses ||
            uniqueDestinations.Count >= MaxUniqueAddresses)
        {
            result.Notes.Add(
                "Unique address counts stopped at the analysis safety limit.");
        }

        return result;
    }

    private static void AddFinding(
        JsonElement root,
        DateTimeOffset? timestamp,
        List<OfflineAnalysisFinding> findings,
        int maxFindings)
    {
        if (findings.Count >= maxFindings)
        {
            return;
        }

        var alert = TryGetProperty(root, "alert");
        var signature = TryGetString(alert, "signature");

        if (string.IsNullOrWhiteSpace(signature))
        {
            var signatureId = TryGetInt64(alert, "signature_id");

            signature = signatureId.HasValue
                ? $"Suricata alert {signatureId.Value.ToString(CultureInfo.InvariantCulture)}"
                : "Unknown Suricata alert";
        }

        findings.Add(new OfflineAnalysisFinding
        {
            Signature = Truncate(signature, 500),
            SignatureId = TryGetInt64(alert, "signature_id"),
            Severity = TryGetInt32(alert, "severity"),
            Category = Truncate(TryGetString(alert, "category"), 200),
            Action = Truncate(TryGetString(alert, "action"), 50),
            Protocol = Truncate(TryGetString(root, "proto"), 30),
            SourceIp = TryGetString(root, "src_ip"),
            SourcePort = TryGetInt32(root, "src_port"),
            DestinationIp = TryGetString(root, "dest_ip"),
            DestinationPort = TryGetInt32(root, "dest_port"),
            Timestamp = timestamp
        });
    }

    private static void AddFlowTalkers(
        JsonElement root,
        Dictionary<(string Ip, string Direction), (long Bytes, long Packets)> talkers)
    {
        var source = TryGetString(root, "src_ip");
        var destination = TryGetString(root, "dest_ip");
        var flow = TryGetProperty(root, "flow");

        var sourceBytes = TryGetInt64(flow, "bytes_toserver") ?? 0;
        var destinationBytes = TryGetInt64(flow, "bytes_toclient") ?? 0;
        var sourcePackets = TryGetInt64(flow, "pkts_toserver") ?? 0;
        var destinationPackets = TryGetInt64(flow, "pkts_toclient") ?? 0;

        AddTalker(
            talkers,
            source,
            "source",
            sourceBytes,
            sourcePackets);

        AddTalker(
            talkers,
            destination,
            "destination",
            destinationBytes,
            destinationPackets);
    }

    private static void AddTalker(
        Dictionary<(string Ip, string Direction), (long Bytes, long Packets)> talkers,
        string? ip,
        string direction,
        long bytes,
        long packets)
    {
        var normalized = NormalizeIp(ip);

        if (normalized == null || bytes <= 0)
        {
            return;
        }

        var key = (normalized, direction);

        if (talkers.TryGetValue(key, out var current))
        {
            talkers[key] = (
                current.Bytes + bytes,
                current.Packets + packets);
        }
        else if (talkers.Count < MaxTrackedTalkers)
        {
            talkers[key] = (bytes, packets);
        }
    }

    private static void LoadAddresses(
        JsonElement root,
        HashSet<string> sources,
        HashSet<string> destinations)
    {
        if (sources.Count < MaxUniqueAddresses)
        {
            var source = NormalizeIp(
                TryGetString(root, "src_ip"));

            if (source != null)
            {
                sources.Add(source);
            }
        }

        if (destinations.Count < MaxUniqueAddresses)
        {
            var destination = NormalizeIp(
                TryGetString(root, "dest_ip"));

            if (destination != null)
            {
                destinations.Add(destination);
            }
        }
    }

    private static void AddName(
        Dictionary<string, long> names,
        string? name,
        int maxTracked)
    {
        var sanitized = SanitizeName(name);

        if (sanitized == null)
        {
            return;
        }

        if (names.TryGetValue(sanitized, out var count))
        {
            names[sanitized] = count + 1;
        }
        else if (names.Count < maxTracked)
        {
            names[sanitized] = 1;
        }
    }

    private static List<OfflineAnalysisNameCount> MapNames(
        Dictionary<string, long> names,
        int max) =>
        names
            .Select(pair => new OfflineAnalysisNameCount
            {
                Name = pair.Key,
                Count = pair.Value
            })
            .OrderByDescending(item => item.Count)
            .ThenBy(item => item.Name)
            .Take(max)
            .ToList();

    private static void AddDnsNames(
        Dictionary<string, long> names,
        JsonElement root,
        int maxTracked)
    {
        var dns = TryGetProperty(root, "dns");

        if (!dns.HasValue || dns.Value.ValueKind != JsonValueKind.Object)
        {
            return;
        }

        // Suricata 8 emits one entry per DNS question in dns.queries[], while
        // older EVE schemas used a single dns.rrname or dns.query[] array.
        // Read every supported shape and count each distinct name once per
        // event so an A/AAAA pair does not create duplicate history entries.
        var candidates = new HashSet<string>(
            StringComparer.OrdinalIgnoreCase);

        CollectDnsArray(candidates, TryGetProperty(dns, "queries"));

        var direct = SanitizeName(TryGetString(dns, "rrname"));

        if (direct != null)
        {
            candidates.Add(direct);
        }

        CollectDnsArray(candidates, TryGetProperty(dns, "query"));

        foreach (var candidate in candidates)
        {
            AddName(names, candidate, maxTracked);
        }
    }

    private static void CollectDnsArray(
        HashSet<string> names,
        JsonElement? array)
    {
        if (!array.HasValue ||
            array.Value.ValueKind != JsonValueKind.Array)
        {
            return;
        }

        foreach (var item in array.Value.EnumerateArray())
        {
            string? candidate = item.ValueKind switch
            {
                JsonValueKind.Object => TryGetString(item, "rrname"),
                JsonValueKind.String => item.GetString(),
                _ => null
            };

            var sanitized = SanitizeName(candidate);

            if (sanitized != null)
            {
                names.Add(sanitized);
            }
        }
    }

    private static JsonElement? TryGetProperty(
        JsonElement? element,
        string name)
    {
        if (!element.HasValue ||
            element.Value.ValueKind != JsonValueKind.Object)
        {
            return null;
        }

        return element.Value.TryGetProperty(name, out var value)
            ? value
            : null;
    }

    private static string? TryGetString(
        JsonElement? element,
        string name)
    {
        var property = TryGetProperty(element, name);

        return property.HasValue &&
               property.Value.ValueKind == JsonValueKind.String
            ? property.Value.GetString()
            : null;
    }

    private static long? TryGetInt64(
        JsonElement? element,
        string name)
    {
        var property = TryGetProperty(element, name);

        if (!property.HasValue)
        {
            return null;
        }

        return property.Value.ValueKind switch
        {
            JsonValueKind.Number when property.Value.TryGetInt64(
                out var value) => value,
            JsonValueKind.String when long.TryParse(
                property.Value.GetString(),
                NumberStyles.Integer,
                CultureInfo.InvariantCulture,
                out var parsed) => parsed,
            _ => null
        };
    }

    private static int? TryGetInt32(
        JsonElement? element,
        string name)
    {
        var value = TryGetInt64(element, name);

        return value is >= int.MinValue and <= int.MaxValue
            ? (int)value.Value
            : null;
    }

    private static DateTimeOffset? TryGetTimestamp(
        JsonElement root,
        string name)
    {
        var value = TryGetString(root, name);

        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        value = value.Trim();

        if (DateTimeOffset.TryParse(
            value,
            CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal |
            DateTimeStyles.AdjustToUniversal,
            out var timestamp))
        {
            return timestamp;
        }

        if (value.Length >= 5)
        {
            var offset = value[^5..];

            if ((offset[0] == '+' || offset[0] == '-') &&
                offset[1..].All(char.IsDigit))
            {
                var normalized =
                    value[..^2] + ":" + value[^2..];

                if (DateTimeOffset.TryParse(
                    normalized,
                    CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeUniversal |
                    DateTimeStyles.AdjustToUniversal,
                    out timestamp))
                {
                    return timestamp;
                }
            }
        }

        return null;
    }

    private static string? NormalizeIp(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        return IPAddress.TryParse(value.Trim(), out var address)
            ? address.ToString()
            : null;
    }

    private static string? SanitizeName(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        var trimmed = value.Trim();

        if (trimmed.Length > 253 ||
            trimmed.Any(character =>
                char.IsControl(character) ||
                char.IsWhiteSpace(character)))
        {
            return null;
        }

        return trimmed;
    }

    private static string? Truncate(
        string? value,
        int maxLength)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        var trimmed = value.Trim();
        return trimmed.Length <= maxLength
            ? trimmed
            : trimmed[..maxLength];
    }
}
