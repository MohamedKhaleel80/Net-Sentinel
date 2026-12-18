using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using NetSentinel.API.DTOs.Alerts;
using NetSentinel.API.Models.Enums;
using NetSentinel.API.Services.Interfaces;

namespace NetSentinel.API.Services.Assistant;

public sealed record AssistantToolContext(int? UserId);

public interface IAssistantTool
{
    string Name { get; }

    string Description { get; }

    JsonObject Parameters { get; }

    Task<JsonNode> ExecuteAsync(
        JsonElement arguments,
        AssistantToolContext context,
        CancellationToken cancellationToken);
}

internal static class ToolJson
{
    public static readonly JsonSerializerOptions Options = new(
        JsonSerializerDefaults.Web)
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    public static JsonNode Node(object value) =>
        JsonSerializer.SerializeToNode(value, Options) ?? new JsonObject();

    public static int? Int(JsonElement arguments, string name)
    {
        if (!arguments.TryGetProperty(name, out var value))
        {
            return null;
        }

        return value.ValueKind switch
        {
            JsonValueKind.Number when value.TryGetInt32(out var number) =>
                number,
            JsonValueKind.String when int.TryParse(
                value.GetString(),
                out var parsed) => parsed,
            _ => null
        };
    }

    public static string? String(JsonElement arguments, string name)
    {
        if (!arguments.TryGetProperty(name, out var value))
        {
            return null;
        }
        return value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;
    }

    public static JsonObject Error(string message) =>
        new() { ["error"] = message };
}

public sealed class IdsStatusTool : IAssistantTool
{
    private readonly IIdsService _ids;

    public IdsStatusTool(IIdsService ids) => _ids = ids;

    public string Name => "get_ids_status";

    public string Description =>
        "Read the current sensor online state, IDS mode, last event time, and per-sensor health. Use this for questions about sensors, Agent health, or monitoring coverage.";

    public JsonObject Parameters => new()
    {
        ["type"] = "object",
        ["properties"] = new JsonObject(),
        ["additionalProperties"] = false
    };

    public async Task<JsonNode> ExecuteAsync(
        JsonElement arguments,
        AssistantToolContext context,
        CancellationToken cancellationToken)
    {
        var status = await _ids.GetStatusAsync(cancellationToken);
        return ToolJson.Node(new
        {
            status.IngestionConfigured,
            status.AnySensorOnline,
            status.OverallStatus,
            status.MonitoringMode,
            status.ActiveSensorId,
            status.LastEventAtUtc,
            status.AlertsLast24Hours,
            status.SensorCount,
            status.OnlineSensorCount,
            status.CheckedAtUtc,
            sensors = status.Sensors.Take(10).Select(sensor => new
            {
                sensor.SensorId,
                sensor.Name,
                sensor.IsOnline,
                sensor.Status,
                sensor.AgentStatus,
                sensor.CaptureStatus,
                sensor.Engine,
                sensor.EngineVersion,
                sensor.SelectedInterfaceName,
                sensor.LastHeartbeatAtUtc,
                sensor.LastError
            })
        });
    }
}

public sealed class RecentAlertsTool : IAssistantTool
{
    private readonly IAlertService _alerts;

    public RecentAlertsTool(IAlertService alerts) => _alerts = alerts;

    public string Name => "get_recent_alerts";

    public string Description =>
        "Read recent live IDS alerts, newest first. Optionally filter by severity (Info, Low, Medium, High, Critical). Returns metadata only, never packet payloads.";

    public JsonObject Parameters => new()
    {
        ["type"] = "object",
        ["properties"] = new JsonObject
        {
            ["limit"] = new JsonObject
            {
                ["type"] = "integer",
                ["minimum"] = 1,
                ["maximum"] = 25,
                ["description"] = "Maximum alerts to return."
            },
            ["severity"] = new JsonObject
            {
                ["type"] = "string",
                ["enum"] = new JsonArray("Info", "Low", "Medium", "High", "Critical"),
                ["description"] = "Optional severity filter."
            }
        },
        ["additionalProperties"] = false
    };

    public async Task<JsonNode> ExecuteAsync(
        JsonElement arguments,
        AssistantToolContext context,
        CancellationToken cancellationToken)
    {
        var limit = Math.Clamp(ToolJson.Int(arguments, "limit") ?? 10, 1, 25);
        AlertSeverity? severity = null;
        var severityText = ToolJson.String(arguments, "severity");
        if (!string.IsNullOrWhiteSpace(severityText) &&
            Enum.TryParse<AlertSeverity>(
                severityText,
                ignoreCase: true,
                out var parsed))
        {
            severity = parsed;
        }

        var result = await _alerts.GetAlertsAsync(new AlertQueryRequest
        {
            Page = 1,
            PageSize = limit,
            Severity = severity
        });

        return ToolJson.Node(new
        {
            result.TotalCount,
            result.Page,
            result.PageSize,
            items = result.Items.Select(alert => new
            {
                alert.Id,
                alert.OccurredAt,
                alert.Protocol,
                alert.SourceIp,
                alert.SourcePort,
                alert.DestinationIp,
                alert.DestinationPort,
                alert.SnortRule,
                alert.Message,
                alert.Severity,
                alert.Status,
                alert.Action,
                alert.SensorName,
                alert.Engine,
                alert.Category,
                alert.RiskScore,
                alert.RiskLevel
            })
        });
    }
}

public sealed class TrafficSummaryTool : IAssistantTool
{
    private readonly NetSentinel.Ntopng.Services.INtopngClient _ntopng;

    public TrafficSummaryTool(NetSentinel.Ntopng.Services.INtopngClient ntopng) =>
        _ntopng = ntopng;

    public string Name => "get_traffic_summary";

    public string Description =>
        "Read the backend's current ntopng traffic summary: active hosts, active flows, throughput, and the measurement time.";

    public JsonObject Parameters => new()
    {
        ["type"] = "object",
        ["properties"] = new JsonObject(),
        ["additionalProperties"] = false
    };

    public async Task<JsonNode> ExecuteAsync(
        JsonElement arguments,
        AssistantToolContext context,
        CancellationToken cancellationToken)
    {
        var summary = await _ntopng.GetTrafficSummaryAsync(cancellationToken);
        return ToolJson.Node(new
        {
            summary.InterfaceName,
            summary.IncomingBitsPerSecond,
            summary.OutgoingBitsPerSecond,
            summary.ActiveHosts,
            summary.ActiveFlows,
            summary.TotalBytes,
            summary.MeasuredAtUtc
        });
    }
}

public sealed class ActiveHostsTool : IAssistantTool
{
    private readonly NetSentinel.Ntopng.Services.INtopngClient _ntopng;

    public ActiveHostsTool(NetSentinel.Ntopng.Services.INtopngClient ntopng) =>
        _ntopng = ntopng;

    public string Name => "get_active_hosts";

    public string Description =>
        "Read current active network hosts observed by ntopng, including addresses, hostnames, throughput, and last-seen time.";

    public JsonObject Parameters => new()
    {
        ["type"] = "object",
        ["properties"] = new JsonObject
        {
            ["limit"] = new JsonObject
            {
                ["type"] = "integer",
                ["minimum"] = 1,
                ["maximum"] = 25,
                ["description"] = "Maximum hosts to return."
            }
        },
        ["additionalProperties"] = false
    };

    public async Task<JsonNode> ExecuteAsync(
        JsonElement arguments,
        AssistantToolContext context,
        CancellationToken cancellationToken)
    {
        var limit = Math.Clamp(ToolJson.Int(arguments, "limit") ?? 15, 1, 25);
        var page = await _ntopng.GetActiveHostsAsync(
            1,
            limit,
            cancellationToken);
        return ToolJson.Node(new
        {
            page.TotalCount,
            page.HasMore,
            items = page.Items.Select(host => new
            {
                host.IpAddress,
                host.Hostname,
                host.MacAddress,
                host.ReceivedBytes,
                host.TransmittedBytes,
                host.TotalBytes,
                host.ThroughputBitsPerSecond,
                host.ActiveFlowCount,
                host.LastSeenUtc
            })
        });
    }
}

public sealed class ActiveFlowsTool : IAssistantTool
{
    private readonly NetSentinel.Ntopng.Services.INtopngClient _ntopng;

    public ActiveFlowsTool(NetSentinel.Ntopng.Services.INtopngClient ntopng) =>
        _ntopng = ntopng;

    public string Name => "get_active_flows";

    public string Description =>
        "Read current active network flows observed by ntopng, including endpoints, protocol, bytes, and last-seen time.";

    public JsonObject Parameters => new()
    {
        ["type"] = "object",
        ["properties"] = new JsonObject
        {
            ["limit"] = new JsonObject
            {
                ["type"] = "integer",
                ["minimum"] = 1,
                ["maximum"] = 25,
                ["description"] = "Maximum flows to return."
            }
        },
        ["additionalProperties"] = false
    };

    public async Task<JsonNode> ExecuteAsync(
        JsonElement arguments,
        AssistantToolContext context,
        CancellationToken cancellationToken)
    {
        var limit = Math.Clamp(ToolJson.Int(arguments, "limit") ?? 15, 1, 25);
        var page = await _ntopng.GetActiveFlowsAsync(
            1,
            limit,
            cancellationToken);
        return ToolJson.Node(new
        {
            page.TotalCount,
            page.HasMore,
            items = page.Items.Select(flow => new
            {
                flow.SourceIp,
                flow.SourcePort,
                flow.DestinationIp,
                flow.DestinationPort,
                flow.TransportProtocol,
                flow.ApplicationProtocol,
                flow.TotalBytes,
                flow.ThroughputBitsPerSecond,
                flow.DurationSeconds,
                flow.LastSeenUtc
            })
        });
    }
}

public sealed class CaptureArtifactsTool : IAssistantTool
{
    private readonly IArtifactService _artifacts;

    public CaptureArtifactsTool(IArtifactService artifacts) =>
        _artifacts = artifacts;

    public string Name => "list_capture_artifacts";

    public string Description =>
        "List capture files visible to the signed-in account with their offline analysis status. Does not return packet contents.";

    public JsonObject Parameters => new()
    {
        ["type"] = "object",
        ["properties"] = new JsonObject
        {
            ["limit"] = new JsonObject
            {
                ["type"] = "integer",
                ["minimum"] = 1,
                ["maximum"] = 25,
                ["description"] = "Maximum captures to return."
            }
        },
        ["additionalProperties"] = false
    };

    public async Task<JsonNode> ExecuteAsync(
        JsonElement arguments,
        AssistantToolContext context,
        CancellationToken cancellationToken)
    {
        var limit = Math.Clamp(ToolJson.Int(arguments, "limit") ?? 10, 1, 25);
        var artifacts = await _artifacts.GetArtifactsAsync(
            context.UserId,
            cancellationToken);

        return ToolJson.Node(new
        {
            total = artifacts.Count,
            items = artifacts.Take(limit).Select(artifact => new
            {
                artifact.Id,
                artifact.Kind,
                artifact.FileName,
                artifact.SizeBytes,
                artifact.CreatedAt,
                artifact.InterfaceName,
                artifact.CaptureFilter,
                artifact.AnalysisStatus,
                artifact.AlertCount,
                artifact.HighCount,
                artifact.LatestAnalysisJobId,
                artifact.AnalyzedAtUtc
            })
        });
    }
}

public sealed class CaptureAnalysisTool : IAssistantTool
{
    private readonly IAnalysisService _analysis;

    public CaptureAnalysisTool(IAnalysisService analysis) =>
        _analysis = analysis;

    public string Name => "get_capture_analysis";

    public string Description =>
        "Read a completed offline Suricata analysis result for one capture analysis job visible to the signed-in account. Returns bounded findings and traffic metadata, never raw packets or payloads.";

    public JsonObject Parameters => new()
    {
        ["type"] = "object",
        ["properties"] = new JsonObject
        {
            ["analysisJobId"] = new JsonObject
            {
                ["type"] = "string",
                ["description"] = "The analysis job id from list_capture_artifacts."
            }
        },
        ["required"] = new JsonArray("analysisJobId"),
        ["additionalProperties"] = false
    };

    public async Task<JsonNode> ExecuteAsync(
        JsonElement arguments,
        AssistantToolContext context,
        CancellationToken cancellationToken)
    {
        var raw = ToolJson.String(arguments, "analysisJobId");
        if (!Guid.TryParse(raw, out var id))
        {
            return ToolJson.Error("A valid analysisJobId is required.");
        }

        var job = await _analysis.GetJobAsync(
            id,
            context.UserId,
            cancellationToken);

        if (job == null)
        {
            return ToolJson.Error(
                "No analysis job with that id is visible to this account.");
        }

        var result = job.Result;
        JsonNode? resultNode = null;
        if (result.HasValue)
        {
            var cloned = result.Value;
            resultNode = JsonNode.Parse(cloned.GetRawText());
        }

        return ToolJson.Node(new
        {
            job.Id,
            job.ArtifactId,
            job.FileName,
            job.FileSizeBytes,
            job.Status,
            job.Error,
            job.Engine,
            job.EngineVersion,
            job.AlertCount,
            job.HighCount,
            job.MediumCount,
            job.LowCount,
            job.CreatedAt,
            job.CompletedAt,
            result = LimitResult(resultNode)
        });
    }

    private static JsonNode? LimitResult(JsonNode? result)
    {
        if (result is not JsonObject root)
        {
            return result;
        }

        var limited = new JsonObject();
        foreach (var property in new[]
                 {
                     "analysisVersion", "engine", "engineVersion", "sourceFile",
                     "capture", "summary"
                 })
        {
            if (root[property] is { } value)
            {
                limited[property] = value.DeepClone();
            }
        }

        limited["findings"] = LimitArray(root["findings"], 20);
        limited["topTalkers"] = LimitArray(root["topTalkers"], 10);
        limited["dnsQueries"] = LimitArray(root["dnsQueries"], 10);
        limited["httpHosts"] = LimitArray(root["httpHosts"], 10);
        limited["tlsServerNames"] = LimitArray(root["tlsServerNames"], 10);
        limited["notes"] = LimitArray(root["notes"], 5);
        return limited;
    }

    private static JsonArray LimitArray(JsonNode? node, int maximum)
    {
        var array = new JsonArray();
        if (node is JsonArray source)
        {
            foreach (var item in source.Take(maximum))
            {
                array.Add(item?.DeepClone());
            }
        }
        return array;
    }
}

public sealed class CaptureJobsTool : IAssistantTool
{
    private readonly ICaptureService _captures;

    public CaptureJobsTool(ICaptureService captures) => _captures = captures;

    public string Name => "list_capture_jobs";

    public string Description =>
        "List live-capture jobs visible to the signed-in account, including pending, running, completed, and failed states.";

    public JsonObject Parameters => new()
    {
        ["type"] = "object",
        ["properties"] = new JsonObject(),
        ["additionalProperties"] = false
    };

    public async Task<JsonNode> ExecuteAsync(
        JsonElement arguments,
        AssistantToolContext context,
        CancellationToken cancellationToken)
    {
        var jobs = await _captures.GetJobsAsync(
            context.UserId,
            cancellationToken);
        return ToolJson.Node(new
        {
            total = jobs.Count,
            items = jobs.Take(10).Select(job => new
            {
                job.Id,
                job.Status,
                job.SensorId,
                job.InterfaceName,
                job.Filter,
                job.MaxDurationSeconds,
                job.MaxBytes,
                job.BytesWritten,
                job.CreatedAt,
                job.StartedAt,
                job.CompletedAt,
                job.Error
            })
        });
    }
}

public sealed class MonitoredDevicesTool : IAssistantTool
{
    private readonly IDeviceService _devices;

    public MonitoredDevicesTool(IDeviceService devices) => _devices = devices;

    public string Name => "list_monitored_devices";

    public string Description =>
        "List devices registered in the NetSentinel inventory with identity, status, and last-seen data.";

    public JsonObject Parameters => new()
    {
        ["type"] = "object",
        ["properties"] = new JsonObject
        {
            ["limit"] = new JsonObject
            {
                ["type"] = "integer",
                ["minimum"] = 1,
                ["maximum"] = 25,
                ["description"] = "Maximum devices to return."
            }
        },
        ["additionalProperties"] = false
    };

    public async Task<JsonNode> ExecuteAsync(
        JsonElement arguments,
        AssistantToolContext context,
        CancellationToken cancellationToken)
    {
        var limit = Math.Clamp(ToolJson.Int(arguments, "limit") ?? 20, 1, 25);
        var devices = await _devices.GetAllAsync();
        return ToolJson.Node(new
        {
            total = devices.Count,
            items = devices.Take(limit).Select(device => new
            {
                device.Id,
                device.Name,
                device.IpAddress,
                device.MacAddress,
                device.Hostname,
                device.OperatingSystem,
                device.DeviceType,
                device.Status,
                device.LastSeen
            })
        });
    }
}
