using System.Net;
using System.Net.Http;
using System.Net.Http.Json;
using System.Text.Json;
using NetSentinel.WindowsAgent.Configuration;

namespace NetSentinel.WindowsAgent.Delivery;

/// <summary>
/// Authenticated HTTPS client for the existing ASP.NET Core API. TLS
/// certificate validation is never bypassed. The API key is sent only in the
/// X-Ids-Api-Key header and is never logged.
///
/// This type is a singleton and owns one long-lived HttpClient, which is the
/// recommended pattern for a process that sends requests continuously.
/// </summary>
public sealed class BackendClient : IDisposable
{
    private static readonly JsonSerializerOptions JsonOptions =
        new(JsonSerializerDefaults.Web);

    private readonly HttpClient _client;
    private readonly IAgentSecretProvider _secrets;
    private readonly BackendOptions _options;
    private readonly ILogger<BackendClient> _logger;

    public BackendClient(
        IAgentSecretProvider secrets,
        IOptions<AgentOptions> options,
        ILogger<BackendClient> logger)
    {
        _secrets = secrets;
        _options = options.Value.Backend;
        _logger = logger;

        var handler = new SocketsHttpHandler
        {
            PooledConnectionLifetime = TimeSpan.FromMinutes(10),
            PooledConnectionIdleTimeout = TimeSpan.FromMinutes(2),
            ConnectTimeout = TimeSpan.FromSeconds(
                Math.Clamp(_options.ConnectTimeoutSeconds, 2, 60)),
            AutomaticDecompression = DecompressionMethods.GZip |
                                     DecompressionMethods.Deflate
        };

        var baseUrl = _options.BaseUrl.TrimEnd('/') + "/";

        _client = new HttpClient(handler, disposeHandler: true)
        {
            BaseAddress = new Uri(baseUrl, UriKind.Absolute),
            Timeout = Timeout.InfiniteTimeSpan,
            MaxResponseContentBufferSize = 1024 * 1024
        };

        _client.DefaultRequestHeaders.UserAgent.ParseAdd(
            "NetSentinel.WindowsAgent/1.0");
    }

    public void Dispose() => _client.Dispose();

    public Task<BackendCallResult<AgentIngestionResponse>> PostEventsAsync(
        AgentEventBatch batch,
        CancellationToken cancellationToken) =>
        PostAsync<AgentIngestionResponse>(
            "api/ids/events",
            batch,
            cancellationToken);

    public Task<BackendCallResult<AgentHeartbeatResponse>> PostHeartbeatAsync(
        Health.AgentHeartbeat heartbeat,
        CancellationToken cancellationToken) =>
        PostAsync<AgentHeartbeatResponse>(
            "api/ids/heartbeat",
            heartbeat,
            cancellationToken);

    public Task<BackendCallResult<AgentCaptureJob>> ClaimCaptureJobAsync(
        string sensorId,
        CancellationToken cancellationToken) =>
        PostAsync<AgentCaptureJob>(
            "api/agent/captures/claim",
            new AgentClaimRequest { SensorId = sensorId },
            cancellationToken);

    public Task<BackendCallResult<AgentCaptureProgressResponse>>
        ReportCaptureProgressAsync(
            string sensorId,
            Guid jobId,
            long bytesWritten,
            CancellationToken cancellationToken) =>
        PostAsync<AgentCaptureProgressResponse>(
            $"api/agent/captures/{jobId:D}/progress",
            new AgentCaptureProgressRequest
            {
                SensorId = sensorId,
                Status = "Running",
                BytesWritten = bytesWritten
            },
            cancellationToken);

    public Task<BackendCallResult<System.Text.Json.JsonElement>>
        UploadCaptureArtifactAsync(
            string sensorId,
            Guid jobId,
            string filePath,
            string sha256,
            CancellationToken cancellationToken) =>
        UploadFileAsync(
            $"api/agent/captures/{jobId:D}/artifact",
            filePath,
            new Dictionary<string, string>
            {
                ["sensorId"] = sensorId,
                ["sha256"] = sha256
            },
            cancellationToken);

    public Task<BackendCallResult<object>> FailCaptureAsync(
        string sensorId,
        Guid jobId,
        string error,
        CancellationToken cancellationToken) =>
        PostAsync<object>(
            $"api/agent/captures/{jobId:D}/fail",
            new AgentCaptureFailRequest
            {
                SensorId = sensorId,
                Error = error
            },
            cancellationToken);

    public Task<BackendCallResult<AgentAnalysisJob>> ClaimAnalysisJobAsync(
        string sensorId,
        CancellationToken cancellationToken) =>
        PostAsync<AgentAnalysisJob>(
            "api/agent/analysis/claim",
            new AgentClaimRequest { SensorId = sensorId },
            cancellationToken);

    public Task<BackendCallResult<AgentAnalysisProgressResponse>>
        ReportAnalysisProgressAsync(
            string sensorId,
            Guid jobId,
            string message,
            CancellationToken cancellationToken) =>
        PostAsync<AgentAnalysisProgressResponse>(
            $"api/agent/analysis/{jobId:D}/progress",
            new AgentAnalysisProgressRequest
            {
                SensorId = sensorId,
                Message = message
            },
            cancellationToken);

    public Task<BackendCallResult<object>> CompleteAnalysisAsync(
        string sensorId,
        Guid jobId,
        string engineVersion,
        object result,
        CancellationToken cancellationToken) =>
        PostAsync<object>(
            $"api/agent/analysis/{jobId:D}/complete",
            new AgentAnalysisCompleteRequest
            {
                SensorId = sensorId,
                Engine = "suricata",
                EngineVersion = engineVersion,
                Result = result
            },
            cancellationToken);

    public Task<BackendCallResult<object>> FailAnalysisAsync(
        string sensorId,
        Guid jobId,
        string error,
        CancellationToken cancellationToken) =>
        PostAsync<object>(
            $"api/agent/analysis/{jobId:D}/fail",
            new AgentAnalysisFailRequest
            {
                SensorId = sensorId,
                Error = error
            },
            cancellationToken);

    public Task<BackendCallResult<object>> CancelAnalysisAsync(
        string sensorId,
        Guid jobId,
        string reason,
        CancellationToken cancellationToken) =>
        PostAsync<object>(
            $"api/agent/analysis/{jobId:D}/cancelled",
            new AgentAnalysisCancelRequest
            {
                SensorId = sensorId,
                Reason = reason
            },
            cancellationToken);

    public async Task<BackendCallResult<string>>
        DownloadAnalysisSourceAsync(
            string sensorId,
            Guid jobId,
            string destinationPath,
            CancellationToken cancellationToken)
    {
        var apiKey = _secrets.GetApiKey();

        if (string.IsNullOrWhiteSpace(apiKey))
        {
            return new BackendCallResult<string>(
                BackendCallKind.AuthenticationFailure,
                null,
                null,
                "The IDS Agent API key is not configured.");
        }

        using var request = new HttpRequestMessage(
            HttpMethod.Get,
            $"api/agent/analysis/{jobId:D}/source?sensorId={Uri.EscapeDataString(sensorId)}");

        request.Headers.TryAddWithoutValidation("X-Ids-Api-Key", apiKey);
        request.Headers.Accept.ParseAdd(
            "application/vnd.tcpdump.pcap");

        using var timeoutSource =
            CancellationTokenSource.CreateLinkedTokenSource(
                cancellationToken);

        timeoutSource.CancelAfter(TimeSpan.FromMinutes(10));

        HttpResponseMessage response;

        try
        {
            response = await _client.SendAsync(
                request,
                HttpCompletionOption.ResponseHeadersRead,
                timeoutSource.Token);
        }
        catch (OperationCanceledException)
            when (!cancellationToken.IsCancellationRequested)
        {
            return new BackendCallResult<string>(
                BackendCallKind.Unreachable,
                null,
                null,
                "The analysis source download timed out.");
        }
        catch (HttpRequestException exception)
        {
            return new BackendCallResult<string>(
                BackendCallKind.Unreachable,
                null,
                null,
                "The backend is unreachable: " + exception.Message);
        }

        using (response)
        {
            var status = (int)response.StatusCode;

            if (!response.IsSuccessStatusCode)
            {
                var body = await ReadBodyAsync(
                    response,
                    timeoutSource.Token);

                return new BackendCallResult<string>(
                    ClassifyFailure(response, status),
                    status,
                    null,
                    ExtractErrorMessage(body) ??
                    $"The backend returned HTTP {status}.");
            }

            try
            {
                await using var source = await response.Content
                    .ReadAsStreamAsync(timeoutSource.Token);

                var directory = Path.GetDirectoryName(destinationPath);

                if (!string.IsNullOrWhiteSpace(directory))
                {
                    Directory.CreateDirectory(directory);
                }

                await using var destination = new FileStream(
                    destinationPath,
                    FileMode.Create,
                    FileAccess.Write,
                    FileShare.None,
                    64 * 1024,
                    FileOptions.Asynchronous |
                    FileOptions.SequentialScan);

                await source.CopyToAsync(
                    destination,
                    timeoutSource.Token);

                await destination.FlushAsync(timeoutSource.Token);

                return new BackendCallResult<string>(
                    BackendCallKind.Success,
                    status,
                    destinationPath,
                    "The analysis source file was downloaded.");
            }
            catch (OperationCanceledException)
                when (!cancellationToken.IsCancellationRequested)
            {
                return new BackendCallResult<string>(
                    BackendCallKind.Unreachable,
                    status,
                    null,
                    "The analysis source download timed out.");
            }
            catch (IOException exception)
            {
                return new BackendCallResult<string>(
                    BackendCallKind.Unreachable,
                    status,
                    null,
                    "The analysis source could not be written: " +
                    exception.Message);
            }
        }
    }

    private async Task<BackendCallResult<System.Text.Json.JsonElement>>
        UploadFileAsync(
            string relativePath,
            string filePath,
            IReadOnlyDictionary<string, string> fields,
            CancellationToken cancellationToken)
    {
        var apiKey = _secrets.GetApiKey();

        if (string.IsNullOrWhiteSpace(apiKey))
        {
            return new BackendCallResult<System.Text.Json.JsonElement>(
                BackendCallKind.AuthenticationFailure,
                null,
                default,
                "The IDS Agent API key is not configured.");
        }

        if (!File.Exists(filePath))
        {
            return new BackendCallResult<System.Text.Json.JsonElement>(
                BackendCallKind.PermanentFailure,
                null,
                default,
                "The local capture file does not exist.");
        }

        await using var stream = new FileStream(
            filePath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read,
            64 * 1024,
            FileOptions.Asynchronous |
            FileOptions.SequentialScan);

        using var content = new MultipartFormDataContent();

        foreach (var (name, value) in fields)
        {
            content.Add(new StringContent(value), name);
        }

        var fileContent = new StreamContent(stream, 64 * 1024);
        fileContent.Headers.ContentType =
            new System.Net.Http.Headers.MediaTypeHeaderValue(
                "application/vnd.tcpdump.pcap");

        content.Add(
            fileContent,
            "file",
            Path.GetFileName(filePath));

        using var request = new HttpRequestMessage(
            HttpMethod.Post,
            relativePath)
        {
            Content = content
        };

        request.Headers.TryAddWithoutValidation(
            "X-Ids-Api-Key",
            apiKey);

        request.Headers.Accept.ParseAdd("application/json");

        using var timeoutSource =
            CancellationTokenSource.CreateLinkedTokenSource(
                cancellationToken);

        timeoutSource.CancelAfter(TimeSpan.FromMinutes(10));

        HttpResponseMessage response;

        try
        {
            response = await _client.SendAsync(
                request,
                HttpCompletionOption.ResponseHeadersRead,
                timeoutSource.Token);
        }
        catch (OperationCanceledException)
            when (!cancellationToken.IsCancellationRequested)
        {
            return new BackendCallResult<System.Text.Json.JsonElement>(
                BackendCallKind.Unreachable,
                null,
                default,
                "The capture artifact upload timed out.");
        }
        catch (HttpRequestException exception)
        {
            return new BackendCallResult<System.Text.Json.JsonElement>(
                BackendCallKind.Unreachable,
                null,
                default,
                "The backend is unreachable: " + exception.Message);
        }

        using (response)
        {
            var status = (int)response.StatusCode;
            var body = await ReadBodyAsync(
                response,
                timeoutSource.Token);

            if (response.IsSuccessStatusCode)
            {
                try
                {
                    using var document = JsonDocument.Parse(body);

                    return new BackendCallResult<System.Text.Json.JsonElement>(
                        BackendCallKind.Success,
                        status,
                        document.RootElement.Clone(),
                        "The capture artifact was accepted.");
                }
                catch (JsonException)
                {
                    return new BackendCallResult<System.Text.Json.JsonElement>(
                        BackendCallKind.Success,
                        status,
                        default,
                        "The backend accepted the capture artifact.");
                }
            }

            return new BackendCallResult<System.Text.Json.JsonElement>(
                ClassifyFailure(response, status),
                status,
                default,
                ExtractErrorMessage(body) ??
                $"The backend returned HTTP {status}.");
        }
    }

    private static BackendCallKind ClassifyFailure(
        HttpResponseMessage response,
        int status)
    {
        if (response.StatusCode is HttpStatusCode.Unauthorized or
            HttpStatusCode.Forbidden)
        {
            return BackendCallKind.AuthenticationFailure;
        }

        if (response.StatusCode is HttpStatusCode.BadRequest or
            HttpStatusCode.UnprocessableEntity or
            HttpStatusCode.Conflict or
            HttpStatusCode.NotFound)
        {
            return BackendCallKind.PermanentFailure;
        }

        if (response.StatusCode == HttpStatusCode.TooManyRequests ||
            status >= 500 ||
            response.StatusCode == HttpStatusCode.RequestTimeout)
        {
            return BackendCallKind.RetryableFailure;
        }

        return BackendCallKind.PermanentFailure;
    }

    private async Task<BackendCallResult<T>> PostAsync<T>(
        string relativePath,
        object payload,
        CancellationToken cancellationToken)
    {
        var apiKey = _secrets.GetApiKey();

        if (string.IsNullOrWhiteSpace(apiKey))
        {
            return new BackendCallResult<T>(
                BackendCallKind.AuthenticationFailure,
                null,
                default,
                "The IDS Agent API key is not configured. Set NETSENTINEL_IDS_API_KEY or install the DPAPI-protected key file.");
        }

        var client = _client;

        using var request = new HttpRequestMessage(
            HttpMethod.Post,
            relativePath)
        {
            Content = JsonContent.Create(payload, options: JsonOptions)
        };

        request.Headers.TryAddWithoutValidation(
            "X-Ids-Api-Key",
            apiKey);

        request.Headers.Accept.ParseAdd("application/json");

        using var timeoutSource =
            CancellationTokenSource.CreateLinkedTokenSource(
                cancellationToken);

        timeoutSource.CancelAfter(
            TimeSpan.FromSeconds(
                Math.Clamp(_options.RequestTimeoutSeconds, 5, 300)));

        HttpResponseMessage response;

        try
        {
            response = await client.SendAsync(
                request,
                HttpCompletionOption.ResponseHeadersRead,
                timeoutSource.Token);
        }
        catch (OperationCanceledException)
            when (!cancellationToken.IsCancellationRequested)
        {
            return new BackendCallResult<T>(
                BackendCallKind.Unreachable,
                null,
                default,
                $"The backend request timed out after {_options.RequestTimeoutSeconds} seconds.");
        }
        catch (HttpRequestException ex)
        {
            return new BackendCallResult<T>(
                BackendCallKind.Unreachable,
                null,
                default,
                "The backend is unreachable: " + ex.Message);
        }
        catch (IOException ex)
        {
            return new BackendCallResult<T>(
                BackendCallKind.Unreachable,
                null,
                default,
                "The backend connection failed: " + ex.Message);
        }

        using (response)
        {
            var status = (int)response.StatusCode;
            var body = await ReadBodyAsync(
                response,
                timeoutSource.Token);

            if (response.StatusCode == HttpStatusCode.NoContent)
            {
                return new BackendCallResult<T>(
                    BackendCallKind.Success,
                    status,
                    default,
                    "The backend accepted the request with no content.");
            }

            if (response.IsSuccessStatusCode)
            {
                try
                {
                    var parsed = JsonSerializer.Deserialize<T>(
                        body,
                        JsonOptions);

                    return new BackendCallResult<T>(
                        BackendCallKind.Success,
                        status,
                        parsed,
                        "Backend accepted the request.");
                }
                catch (JsonException ex)
                {
                    _logger.LogWarning(
                        ex,
                        "The backend returned HTTP {Status} with an unreadable body. The successful status is treated as acceptance.",
                        status);

                    return new BackendCallResult<T>(
                        BackendCallKind.Success,
                        status,
                        default,
                        "Backend returned success with an unreadable response body.");
                }
            }

            var message = ExtractErrorMessage(body)
                ?? $"The backend returned HTTP {status}.";

            if (response.StatusCode is HttpStatusCode.Unauthorized or
                HttpStatusCode.Forbidden)
            {
                return new BackendCallResult<T>(
                    BackendCallKind.AuthenticationFailure,
                    status,
                    default,
                    "The backend rejected the Agent API key: " + message);
            }

            if (response.StatusCode is HttpStatusCode.BadRequest or
                HttpStatusCode.UnprocessableEntity)
            {
                return new BackendCallResult<T>(
                    BackendCallKind.PermanentFailure,
                    status,
                    default,
                    "The backend rejected the request as invalid: " + message);
            }

            if (response.StatusCode == HttpStatusCode.TooManyRequests ||
                status >= 500 ||
                response.StatusCode == HttpStatusCode.RequestTimeout)
            {
                return new BackendCallResult<T>(
                    BackendCallKind.RetryableFailure,
                    status,
                    default,
                    "The backend is temporarily unable to process the request: " + message);
            }

            return new BackendCallResult<T>(
                BackendCallKind.PermanentFailure,
                status,
                default,
                "The backend rejected the request: " + message);
        }
    }

    private static async Task<string> ReadBodyAsync(
        HttpResponseMessage response,
        CancellationToken cancellationToken)
    {
        try
        {
            var body = await response.Content.ReadAsStringAsync(
                cancellationToken);

            return body.Length <= 4000
                ? body
                : body[..4000];
        }
        catch (Exception)
        {
            return string.Empty;
        }
    }

    private static string? ExtractErrorMessage(string body)
    {
        if (string.IsNullOrWhiteSpace(body))
        {
            return null;
        }

        try
        {
            using var document = JsonDocument.Parse(body);
            var root = document.RootElement;

            foreach (var property in new[] { "message", "detail", "title" })
            {
                if (root.TryGetProperty(property, out var value) &&
                    value.ValueKind == JsonValueKind.String)
                {
                    return value.GetString();
                }
            }
        }
        catch (JsonException)
        {
            // Fall through to the truncated raw body.
        }

        return body.Length <= 500
            ? body
            : body[..500];
    }
}
