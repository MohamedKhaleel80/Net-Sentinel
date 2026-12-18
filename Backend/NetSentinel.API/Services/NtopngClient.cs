using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using NetSentinel.Ntopng.Models.Traffic;
using NetSentinel.Ntopng.Options;

namespace NetSentinel.Ntopng.Services;

/// <summary>
/// ntopng REST v2 client. Endpoint status:
///  - get/interface/data.lua   : documented example (ifid) - response keys still need validation on your version.
///  - get/host/active.lua      : documented example (ifid) - row field names are best-effort, NEEDS VALIDATION.
///  - get/flow/active.lua      : NOT verified from docs - NEEDS VALIDATION.
///  - get/interface/l7/stats.lua (ndpistats_mode=count): documented example; used instead of the candidate
///    flow/l7/counters.lua, which could not be confirmed. Response shape NEEDS VALIDATION.
/// Pagination params (currentPage/perPage) are assumptions; if ntopng ignores them the client slices locally.
/// </summary>
public sealed class NtopngClient : INtopngClient
{
    private const string InterfaceDataPath = "lua/rest/v2/get/interface/data.lua";
    private const string ActiveHostsPath = "lua/rest/v2/get/host/active.lua";
    private const string ActiveFlowsPath = "lua/rest/v2/get/flow/active.lua";
    private const string L7StatsPath = "lua/rest/v2/get/interface/l7/stats.lua";
    private const string L7Mode = "count";

    private readonly HttpClient _http;
    private readonly NtopngOptions _options;
    private readonly ILogger<NtopngClient> _log;

    public NtopngClient(HttpClient http, IOptions<NtopngOptions> options, ILogger<NtopngClient> log)
    {
        _http = http; _options = options.Value; _log = log;
    }

    public async Task<TrafficSummaryDto> GetTrafficSummaryAsync(CancellationToken ct = default)
    {
        var rsp = await GetRspAsync(InterfaceDataPath, Ifid(), ct);
        if (rsp.ValueKind != JsonValueKind.Object)
            throw new NtopngException(NtopngErrorKind.InvalidResponse, "Unexpected interface data format from ntopng.");
        return new TrafficSummaryDto
        {
            InterfaceId = _options.InterfaceId,
            InterfaceName = J.Str(rsp, "ifname"),
            Status = J.Str(rsp, "status"),
            IncomingBitsPerSecond = J.Dbl(rsp, "throughput.download.bps"),
            OutgoingBitsPerSecond = J.Dbl(rsp, "throughput.upload.bps"),
            ReceivedBytes = J.Long(rsp, "bytes_download", "bytes.rcvd"),
            TransmittedBytes = J.Long(rsp, "bytes_upload", "bytes.sent"),
            TotalBytes = J.Long(rsp, "bytes"),
            ActiveHosts = J.Long(rsp, "num_hosts"),
            ActiveFlows = J.Long(rsp, "num_flows"),
            MeasuredAtUtc = DateTimeOffset.UtcNow
        };
    }

    public async Task<PagedResult<NetworkHostDto>> GetActiveHostsAsync(int page, int pageSize, CancellationToken ct = default)
    {
        var q = Ifid(); q["currentPage"] = page.ToString(); q["perPage"] = pageSize.ToString();
        var rsp = await GetRspAsync(ActiveHostsPath, q, ct);
        var (rows, total) = ExtractRows(rsp, page, pageSize);
        var items = rows.Select(r => new NetworkHostDto
        {
            IpAddress = J.Str(r, "ip", "host", "ip_address"),
            MacAddress = J.Str(r, "mac", "mac_address"),
            Hostname = J.Str(r, "name", "hostname"),
            ReceivedBytes = J.Long(r, "bytes.recvd", "bytes.rcvd", "bytes_rcvd", "bytes_received"),
            TransmittedBytes = J.Long(r, "bytes.sent", "bytes_sent"),
            TotalBytes = J.Long(r, "bytes.total", "bytes", "total_bytes"),
            ThroughputBitsPerSecond = J.Dbl(r, "thpt.bps"),
            ThroughputPacketsPerSecond = J.Dbl(r, "thpt.pps"),
            ActiveFlowCount = (int?)J.Long(r, "num_flows.total", "num_flows"),
            LastSeenUtc = J.Time(r, "last_seen", "lastseen")
        }).ToList();
        return Page(items, page, pageSize, total);
    }

    public async Task<PagedResult<TrafficFlowDto>> GetActiveFlowsAsync(int page, int pageSize, CancellationToken ct = default)
    {
        var q = Ifid(); q["currentPage"] = page.ToString(); q["perPage"] = pageSize.ToString();
        var rsp = await GetRspAsync(ActiveFlowsPath, q, ct);
        var (rows, total) = ExtractRows(rsp, page, pageSize);
        var items = rows.Select(r =>
        {
            var (receivedBytes, transmittedBytes) = ReadFlowBytes(r);
            return new TrafficFlowDto
            {
                FlowKey = J.Str(r, "key", "hash_id"),
                SourceIp = J.Str(r, "client.ip", "cli_ip", "client"),
                SourceName = J.Str(r, "client.name", "cli_name"),
                DestinationIp = J.Str(r, "server.ip", "srv_ip", "server"),
                DestinationName = J.Str(r, "server.name", "srv_name"),
                SourcePort = (int?)J.Long(r, "client.port", "cli_port"),
                DestinationPort = (int?)J.Long(r, "server.port", "srv_port"),
                TransportProtocol = J.Str(r, "protocol.l4", "l4_proto"),
                ApplicationProtocol = J.Str(r, "protocol.l7", "l7_proto", "application"),
                Status = J.Str(r, "status", "state"),
                ReceivedBytes = receivedBytes,
                TransmittedBytes = transmittedBytes,
                TotalBytes = J.Long(r, "bytes", "total_bytes"),
                ThroughputBitsPerSecond = J.Dbl(r, "thpt.bps"),
                ThroughputPacketsPerSecond = J.Dbl(r, "thpt.pps"),
                DurationSeconds = (int?)J.Long(r, "duration"),
                StartTimeUtc = J.Time(r, "first_seen", "start"),
                LastSeenUtc = J.Time(r, "last_seen", "end")
            };
        }).ToList();
        return Page(items, page, pageSize, total);
    }

    /// <summary>
    /// ntopng reports flow volume as one total plus a client/server percentage
    /// breakdown, rather than separate rx/tx byte counters.
    /// </summary>
    private static (long? Received, long? Transmitted) ReadFlowBytes(JsonElement r)
    {
        var total = J.Long(r, "bytes", "total_bytes");
        var clientToServerPct = J.Pct(r, "breakdown.cli2srv", "cli2srv_pct");
        var serverToClientPct = J.Pct(r, "breakdown.srv2cli", "srv2cli_pct");

        var transmitted = total.HasValue && clientToServerPct.HasValue
            ? (long)Math.Round(total.Value * clientToServerPct.Value / 100d)
            : J.Long(r, "cli2srv_bytes", "bytes_sent", "bytes.sent");

        var received = total.HasValue && serverToClientPct.HasValue
            ? (long)Math.Round(total.Value * serverToClientPct.Value / 100d)
            : J.Long(r, "srv2cli_bytes", "bytes_rcvd", "bytes.rcvd");

        return (received, transmitted);
    }

    public async Task<IReadOnlyList<TrafficProtocolDto>> GetProtocolStatsAsync(CancellationToken ct = default)
    {
        var q = Ifid(); q["ndpistats_mode"] = L7Mode;
        var rsp = await GetRspAsync(L7StatsPath, q, ct);
        var raw = new List<(string Name, double? Value, long? Packets)>();

        if (rsp.ValueKind == JsonValueKind.Object && rsp.TryGetProperty("data", out var d) && d.ValueKind == JsonValueKind.Array)
            rsp = d;

        if (rsp.ValueKind == JsonValueKind.Array)
        {
            foreach (var e in rsp.EnumerateArray())
            {
                if (e.ValueKind != JsonValueKind.Object) continue;
                var name = J.Str(e, "label", "name", "protocol");
                if (name is null) continue;
                raw.Add((name, J.Dbl(e, "value", "bytes", "count"), J.Long(e, "packets")));
            }
        }
        else if (rsp.ValueKind == JsonValueKind.Object &&
                 rsp.TryGetProperty("labels", out var labels) && labels.ValueKind == JsonValueKind.Array)
        {
            var series = J.First(rsp, "series", "values", "data");
            if (series is { ValueKind: JsonValueKind.Array } s)
            {
                var vals = s.EnumerateArray().ToList();
                var names = labels.EnumerateArray().ToList();
                for (var i = 0; i < Math.Min(vals.Count, names.Count); i++)
                    raw.Add((names[i].ToString(), vals[i].ValueKind == JsonValueKind.Number ? vals[i].GetDouble() : null, null));
            }
        }
        else
            throw new NtopngException(NtopngErrorKind.InvalidResponse, "Unexpected protocol statistics format from ntopng.");

        var sum = raw.Where(r => r.Value.HasValue).Sum(r => r.Value!.Value);
        return raw.Select(r => new TrafficProtocolDto
        {
            Name = r.Name, Volume = r.Value, Metric = L7Mode, Packets = r.Packets,
            Percentage = r.Value.HasValue && sum > 0 ? Math.Round(r.Value.Value / sum * 100, 2) : null
        }).OrderByDescending(p => p.Volume ?? 0).ToList();
    }

    public async Task<NtopngHealthDto> CheckHealthAsync(CancellationToken ct = default)
    {
        try
        {
            var rsp = await GetRspAsync(InterfaceDataPath, Ifid(), ct);
            return new NtopngHealthDto
            {
                Reachable = true, Authenticated = true, Status = "ok",
                InterfaceId = _options.InterfaceId,
                InterfaceName = rsp.ValueKind == JsonValueKind.Object ? J.Str(rsp, "ifname") : null,
                CheckedAtUtc = DateTimeOffset.UtcNow
            };
        }
        catch (NtopngException ex)
        {
            // A reachable ntopng can still reject credentials or return bad
            // data. Only UpstreamError proves authentication succeeded.
            var reachable = ex.Kind is not (NtopngErrorKind.Unreachable or NtopngErrorKind.Timeout);

            return new NtopngHealthDto
            {
                Reachable = reachable,
                Authenticated = ex.Kind == NtopngErrorKind.UpstreamError,
                Status = ex.Kind.ToString(),
                Message = ex.Message,
                CheckedAtUtc = DateTimeOffset.UtcNow
            };
        }
    }

    // ---------- internals ----------

    private Dictionary<string, string> Ifid() => new() { ["ifid"] = _options.InterfaceId.ToString() };

    private static PagedResult<T> Page<T>(List<T> items, int page, int pageSize, long? total) => new()
    {
        Items = items, Page = page, PageSize = pageSize, TotalCount = total,
        HasMore = total.HasValue ? (long)page * pageSize < total.Value : items.Count >= pageSize
    };

    /// <summary>Accepts a bare array or an object with "data". Slices locally if ntopng ignored paging.</summary>
    private static (List<JsonElement> Rows, long? Total) ExtractRows(JsonElement rsp, int page, int pageSize)
    {
        JsonElement arr;
        long? total = null;
        if (rsp.ValueKind == JsonValueKind.Array) arr = rsp;
        else if (rsp.ValueKind == JsonValueKind.Object && rsp.TryGetProperty("data", out var d) && d.ValueKind == JsonValueKind.Array)
        {
            arr = d;
            total = J.Long(rsp, "recordsFiltered", "recordsTotal", "totalRows", "total");
        }
        else throw new NtopngException(NtopngErrorKind.InvalidResponse, "Unexpected list format from ntopng.");

        var rows = arr.EnumerateArray().Where(e => e.ValueKind == JsonValueKind.Object).ToList();
        if (rows.Count > pageSize)
        {
            total ??= rows.Count;
            rows = rows.Skip((page - 1) * pageSize).Take(pageSize).ToList();
        }
        return (rows, total);
    }

    private static bool LooksLikeLoginPage(string body) =>
        body.Contains("/lua/login.lua", StringComparison.OrdinalIgnoreCase) ||
        body.Contains("name=\"username\"", StringComparison.OrdinalIgnoreCase) ||
        body.Contains("name=\"password\"", StringComparison.OrdinalIgnoreCase);

    private async Task<JsonElement> GetRspAsync(string path, Dictionary<string, string> query, CancellationToken ct)
    {
        var url = path + "?" + string.Join("&", query.Select(kv => $"{Uri.EscapeDataString(kv.Key)}={Uri.EscapeDataString(kv.Value)}"));
        HttpResponseMessage resp;
        try
        {
            resp = await _http.GetAsync(url, ct);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            _log.LogWarning("ntopng request to {Path} timed out", path);
            throw new NtopngException(NtopngErrorKind.Timeout, "ntopng did not respond in time.");
        }
        catch (HttpRequestException ex)
        {
            _log.LogWarning(ex, "ntopng unreachable for {Path}", path);
            throw new NtopngException(NtopngErrorKind.Unreachable, "Unable to connect to ntopng.", ex);
        }

        using (resp)
        {
            var code = (int)resp.StatusCode;
            if (code is 401 or 403)
            {
                _log.LogWarning("ntopng rejected credentials for {Path} ({Status})", path, code);
                throw new NtopngException(NtopngErrorKind.AuthenticationFailed, "ntopng rejected the configured credentials.");
            }
            if (!resp.IsSuccessStatusCode)
            {
                _log.LogWarning("ntopng returned HTTP {Status} for {Path}", code, path);
                throw new NtopngException(NtopngErrorKind.UpstreamError, $"ntopng returned HTTP {code}.");
            }

            var body = await resp.Content.ReadAsStringAsync(ct);

            JsonDocument doc;
            try
            {
                doc = JsonDocument.Parse(body);
            }
            catch (JsonException ex)
            {
                // A redirect to the HTML login page usually means the Basic
                // credentials were rejected, even though the final status was
                // 200. Report that distinctly from malformed upstream data.
                if (LooksLikeLoginPage(body))
                {
                    _log.LogWarning("ntopng redirected {Path} to its login page; credentials were rejected", path);
                    throw new NtopngException(NtopngErrorKind.AuthenticationFailed, "ntopng rejected the configured credentials.", ex);
                }

                _log.LogWarning("ntopng returned non-JSON content for {Path} ({ContentType})", path, resp.Content.Headers.ContentType?.MediaType);
                throw new NtopngException(NtopngErrorKind.InvalidResponse, "ntopng returned a response that is not valid JSON.", ex);
            }

            using (doc)
            {
                var root = doc.RootElement;
                if (root.ValueKind == JsonValueKind.Object && root.TryGetProperty("rc", out var rc))
                {
                    if (rc.ValueKind == JsonValueKind.Number && rc.GetInt32() != 0)
                    {
                        _log.LogWarning("ntopng API rc={Rc} for {Path}", rc.GetInt32(), path);
                        throw new NtopngException(NtopngErrorKind.UpstreamError, $"ntopng reported an error (rc={rc.GetInt32()}).");
                    }
                    return root.TryGetProperty("rsp", out var rsp) ? rsp.Clone() : root.Clone();
                }
                return root.Clone();
            }
        }
    }
}

/// <summary>Tolerant JSON readers: dotted paths, first match wins, numeric strings accepted.</summary>
internal static class J
{
    public static JsonElement? Find(JsonElement e, string path)
    {
        var cur = e;
        foreach (var seg in path.Split('.'))
        {
            if (cur.ValueKind != JsonValueKind.Object || !cur.TryGetProperty(seg, out cur)) return null;
        }
        return cur.ValueKind == JsonValueKind.Null ? null : cur;
    }

    public static JsonElement? First(JsonElement e, params string[] paths)
    {
        foreach (var p in paths) { var f = Find(e, p); if (f.HasValue) return f; }
        return null;
    }

    public static string? Str(JsonElement e, params string[] paths)
    {
        foreach (var p in paths)
        {
            var f = Find(e, p);
            if (f is null) continue;
            if (f.Value.ValueKind is JsonValueKind.String or JsonValueKind.Number)
            {
                var s = f.Value.ToString();
                if (!string.IsNullOrWhiteSpace(s)) return s;
            }
        }
        return null;
    }

    public static double? Dbl(JsonElement e, params string[] paths)
    {
        foreach (var p in paths)
        {
            var f = Find(e, p);
            if (f is null) continue;
            if (f.Value.ValueKind == JsonValueKind.Number && f.Value.TryGetDouble(out var d)) return d;
            if (f.Value.ValueKind == JsonValueKind.String &&
                double.TryParse(f.Value.GetString(), System.Globalization.NumberStyles.Float,
                    System.Globalization.CultureInfo.InvariantCulture, out var ds)) return ds;
        }
        return null;
    }

    public static long? Long(JsonElement e, params string[] paths) => Dbl(e, paths) is { } d ? (long)d : null;

    /// <summary>Reads a percentage, accepting both numbers and strings such as "94" or "94%".</summary>
    public static double? Pct(JsonElement e, params string[] paths)
    {
        foreach (var p in paths)
        {
            var f = Find(e, p);
            if (f is null) continue;
            if (f.Value.ValueKind == JsonValueKind.Number &&
                f.Value.TryGetDouble(out var d)) return d;
            if (f.Value.ValueKind == JsonValueKind.String)
            {
                var s = f.Value.GetString()?.Trim().TrimEnd('%').Trim();
                if (double.TryParse(s, System.Globalization.NumberStyles.Float,
                        System.Globalization.CultureInfo.InvariantCulture, out var ds)) return ds;
            }
        }
        return null;
    }

    public static DateTimeOffset? Time(JsonElement e, params string[] paths)
    {
        foreach (var p in paths)
        {
            var f = Find(e, p);
            if (f is null) continue;
            if (f.Value.ValueKind == JsonValueKind.Number && f.Value.TryGetInt64(out var n) && n > 0)
                return n > 100_000_000_000 ? DateTimeOffset.FromUnixTimeMilliseconds(n) : DateTimeOffset.FromUnixTimeSeconds(n);
            if (f.Value.ValueKind == JsonValueKind.String &&
                DateTimeOffset.TryParse(f.Value.GetString(), null, System.Globalization.DateTimeStyles.AssumeUniversal, out var t)) return t;
        }
        return null;
    }
}
