using System.Globalization;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using NetSentinel.WindowsAgent.Configuration;
using NetSentinel.WindowsAgent.Events;

namespace NetSentinel.WindowsAgent.Queue;

public sealed record QueueStats(
    long Pending,
    long DeadLetter,
    long Delivered,
    long Capacity,
    long DatabaseBytes,
    DateTimeOffset? OldestPendingAtUtc);

public sealed record QueuedEvent(
    long Id,
    string Fingerprint,
    string EventType,
    DateTimeOffset OccurredAt,
    AgentEvent Event,
    int Attempts);

public sealed record PendingEvent(
    string Fingerprint,
    string EventType,
    DateTimeOffset OccurredAt,
    AgentEvent Event);

public sealed class QueueCapacityExceededException : Exception
{
    public QueueCapacityExceededException(string message)
        : base(message)
    {
    }
}

/// <summary>
/// Durable local SQLite outbox. Pending security events are never deleted to
/// satisfy a limit; when capacity is reached ingestion pauses and reports the
/// condition instead.
/// </summary>
public sealed class SqliteEventQueue
{
    private static readonly JsonSerializerOptions SerializerOptions =
        new(JsonSerializerDefaults.Web);

    private readonly QueueOptions _options;
    private readonly string _path;
    private readonly string _connectionString;
    private readonly ILogger<SqliteEventQueue> _logger;
    private readonly SemaphoreSlim _initializeGate = new(1, 1);
    private bool _initialized;

    public SqliteEventQueue(
        IOptions<AgentOptions> options,
        ILogger<SqliteEventQueue> logger)
    {
        _options = options.Value.Queue;
        _logger = logger;
        _path = AgentPathResolver.ResolveAgainstDataRoot(
            options.Value,
            _options.Path,
            "Agent:Queue:Path");

        var directory = Path.GetDirectoryName(_path);

        if (!string.IsNullOrWhiteSpace(directory))
        {
            Directory.CreateDirectory(directory);
        }

        _connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = _path,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Pooling = true,
            DefaultTimeout = 10
        }.ToString();
    }

    public string DatabasePath => _path;

    public async Task InitializeAsync(
        CancellationToken cancellationToken = default)
    {
        if (_initialized)
        {
            return;
        }

        await _initializeGate.WaitAsync(cancellationToken);

        try
        {
            if (_initialized)
            {
                return;
            }

            await using var connection = await OpenAsync(cancellationToken);

            await using var command = connection.CreateCommand();
            command.CommandText =
                """
                CREATE TABLE IF NOT EXISTS Outbox (
                    Id INTEGER PRIMARY KEY AUTOINCREMENT,
                    Fingerprint TEXT NOT NULL,
                    EventType TEXT NOT NULL,
                    OccurredAt TEXT NOT NULL,
                    Payload TEXT NOT NULL,
                    Status INTEGER NOT NULL DEFAULT 0,
                    Attempts INTEGER NOT NULL DEFAULT 0,
                    NextAttemptAt TEXT NOT NULL,
                    CreatedAt TEXT NOT NULL,
                    DeliveredAt TEXT NULL,
                    LastError TEXT NULL
                );
                CREATE UNIQUE INDEX IF NOT EXISTS IX_Outbox_Fingerprint
                    ON Outbox(Fingerprint);
                CREATE INDEX IF NOT EXISTS IX_Outbox_Status_NextAttempt
                    ON Outbox(Status, NextAttemptAt);
                CREATE INDEX IF NOT EXISTS IX_Outbox_DeliveredAt
                    ON Outbox(DeliveredAt);
                """;

            await command.ExecuteNonQueryAsync(cancellationToken);

            _initialized = true;

            _logger.LogInformation(
                "Durable event queue ready at {Path}.",
                _path);
        }
        finally
        {
            _initializeGate.Release();
        }
    }

    public async Task<int> EnqueueAsync(
        IReadOnlyList<PendingEvent> events,
        CancellationToken cancellationToken = default)
    {
        if (events.Count == 0)
        {
            return 0;
        }

        await InitializeAsync(cancellationToken);

        var stats = await GetStatsAsync(cancellationToken);

        if (stats.Pending + events.Count > _options.MaxPendingEvents)
        {
            throw new QueueCapacityExceededException(
                $"The local queue holds {stats.Pending} pending events and the configured limit is {_options.MaxPendingEvents}. EVE ingestion is paused; unread EVE data remains on disk until delivery resumes.");
        }

        if (stats.DatabaseBytes >= _options.MaxDatabaseBytes)
        {
            throw new QueueCapacityExceededException(
                $"The local queue database is {stats.DatabaseBytes} bytes and the configured limit is {_options.MaxDatabaseBytes}. EVE ingestion is paused; no pending security event was deleted.");
        }

        await using var connection = await OpenAsync(cancellationToken);
        await using var transaction = await connection.BeginTransactionAsync(cancellationToken);

        var added = 0;
        var now = DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture);

        foreach (var item in events)
        {
            await using var command = connection.CreateCommand();
            command.Transaction = (SqliteTransaction)transaction;
            command.CommandText =
                """
                INSERT OR IGNORE INTO Outbox
                    (Fingerprint, EventType, OccurredAt, Payload, Status, Attempts, NextAttemptAt, CreatedAt)
                VALUES
                    ($fingerprint, $eventType, $occurredAt, $payload, 0, 0, $nextAttemptAt, $createdAt);
                """;

            command.Parameters.AddWithValue("$fingerprint", item.Fingerprint);
            command.Parameters.AddWithValue("$eventType", item.EventType);
            command.Parameters.AddWithValue(
                "$occurredAt",
                item.OccurredAt.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture));
            command.Parameters.AddWithValue(
                "$payload",
                JsonSerializer.Serialize(item.Event, SerializerOptions));
            command.Parameters.AddWithValue("$nextAttemptAt", now);
            command.Parameters.AddWithValue("$createdAt", now);

            added += await command.ExecuteNonQueryAsync(cancellationToken);
        }

        await transaction.CommitAsync(cancellationToken);

        return added;
    }

    public async Task<IReadOnlyList<QueuedEvent>> GetPendingAsync(
        int batchSize,
        CancellationToken cancellationToken = default)
    {
        await InitializeAsync(cancellationToken);

        var result = new List<QueuedEvent>();
        var corrupt = new List<(long Id, string Reason)>();

        await using var connection = await OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText =
            """
            SELECT Id, Fingerprint, EventType, OccurredAt, Payload, Attempts
            FROM Outbox
            WHERE Status = 0 AND NextAttemptAt <= $now
            ORDER BY Id
            LIMIT $limit;
            """;

        command.Parameters.AddWithValue(
            "$now",
            DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture));
        command.Parameters.AddWithValue("$limit", Math.Clamp(batchSize, 1, 500));

        await using (var reader = await command.ExecuteReaderAsync(cancellationToken))
        {
            while (await reader.ReadAsync(cancellationToken))
            {
                var id = reader.GetInt64(0);
                var fingerprint = reader.GetString(1);
                var eventType = reader.GetString(2);
                var occurredAt = DateTimeOffset.Parse(
                    reader.GetString(3),
                    CultureInfo.InvariantCulture,
                    DateTimeStyles.RoundtripKind);
                var payload = reader.GetString(4);
                var attempts = reader.GetInt32(5);

                try
                {
                    var agentEvent = JsonSerializer.Deserialize<AgentEvent>(
                        payload,
                        SerializerOptions);

                    if (agentEvent == null)
                    {
                        throw new JsonException("Queued payload deserialized to null.");
                    }

                    result.Add(new QueuedEvent(
                        id,
                        fingerprint,
                        eventType,
                        occurredAt,
                        agentEvent,
                        attempts));
                }
                catch (JsonException ex)
                {
                    corrupt.Add((id, "Corrupt queued payload: " + ex.Message));
                }
            }
        }

        // Quarantine after the read command is disposed. Writing to the same
        // table while a reader is open can fail with SQLITE_LOCKED even in WAL
        // mode, and a corrupt payload must never be silently deleted.
        foreach (var item in corrupt)
        {
            _logger.LogError(
                "Queued event {QueueId} has a corrupt payload. It is retained as a dead letter instead of being silently deleted.",
                item.Id);

            await MarkDeadLetterAsync(
                item.Id,
                item.Reason,
                cancellationToken);
        }

        return result;
    }

    public async Task MarkDeliveredAsync(
        IReadOnlyCollection<long> ids,
        CancellationToken cancellationToken = default)
    {
        if (ids.Count == 0)
        {
            return;
        }

        await InitializeAsync(cancellationToken);

        await using var connection = await OpenAsync(cancellationToken);
        await using var transaction = await connection.BeginTransactionAsync(cancellationToken);

        foreach (var id in ids)
        {
            await using var command = connection.CreateCommand();
            command.Transaction = (SqliteTransaction)transaction;
            command.CommandText =
                """
                UPDATE Outbox
                SET Status = 1,
                    DeliveredAt = $deliveredAt,
                    LastError = NULL
                WHERE Id = $id AND Status = 0;
                """;

            command.Parameters.AddWithValue(
                "$deliveredAt",
                DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture));
            command.Parameters.AddWithValue("$id", id);

            await command.ExecuteNonQueryAsync(cancellationToken);
        }

        await transaction.CommitAsync(cancellationToken);
    }

    public async Task MarkRetryAsync(
        IReadOnlyCollection<long> ids,
        string error,
        int attempts,
        DateTimeOffset nextAttemptAt,
        CancellationToken cancellationToken = default)
    {
        if (ids.Count == 0)
        {
            return;
        }

        await InitializeAsync(cancellationToken);

        await using var connection = await OpenAsync(cancellationToken);
        await using var transaction = await connection.BeginTransactionAsync(cancellationToken);

        foreach (var id in ids)
        {
            await using var command = connection.CreateCommand();
            command.Transaction = (SqliteTransaction)transaction;
            command.CommandText =
                """
                UPDATE Outbox
                SET Attempts = $attempts,
                    NextAttemptAt = $nextAttemptAt,
                    LastError = $error
                WHERE Id = $id AND Status = 0;
                """;

            command.Parameters.AddWithValue("$attempts", attempts);
            command.Parameters.AddWithValue(
                "$nextAttemptAt",
                nextAttemptAt.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture));
            command.Parameters.AddWithValue("$error", Truncate(error, 2000));
            command.Parameters.AddWithValue("$id", id);

            await command.ExecuteNonQueryAsync(cancellationToken);
        }

        await transaction.CommitAsync(cancellationToken);
    }

    public async Task MarkDeadLetterAsync(
        long id,
        string error,
        CancellationToken cancellationToken = default)
    {
        await InitializeAsync(cancellationToken);

        await using var connection = await OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText =
            """
            UPDATE Outbox
            SET Status = 2,
                LastError = $error
            WHERE Id = $id AND Status = 0;
            """;

        command.Parameters.AddWithValue("$error", Truncate(error, 2000));
        command.Parameters.AddWithValue("$id", id);

        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    public async Task<QueueStats> GetStatsAsync(
        CancellationToken cancellationToken = default)
    {
        await InitializeAsync(cancellationToken);

        await using var connection = await OpenAsync(cancellationToken);

        var pending = await ScalarAsync(
            connection,
            "SELECT COUNT(*) FROM Outbox WHERE Status = 0;",
            cancellationToken);

        var deadLetter = await ScalarAsync(
            connection,
            "SELECT COUNT(*) FROM Outbox WHERE Status = 2;",
            cancellationToken);

        var delivered = await ScalarAsync(
            connection,
            "SELECT COUNT(*) FROM Outbox WHERE Status = 1;",
            cancellationToken);

        DateTimeOffset? oldest = null;

        await using (var command = connection.CreateCommand())
        {
            command.CommandText =
                "SELECT MIN(CreatedAt) FROM Outbox WHERE Status = 0;";

            var value = await command.ExecuteScalarAsync(cancellationToken);

            if (value is string text &&
                DateTimeOffset.TryParse(
                    text,
                    CultureInfo.InvariantCulture,
                    DateTimeStyles.RoundtripKind,
                    out var parsed))
            {
                oldest = parsed;
            }
        }

        long bytes = 0;

        try
        {
            bytes = new FileInfo(_path).Exists
                ? new FileInfo(_path).Length
                : 0;
        }
        catch (IOException)
        {
            // Size is diagnostic only.
        }

        return new QueueStats(
            pending,
            deadLetter,
            delivered,
            _options.MaxPendingEvents,
            bytes,
            oldest);
    }

    public async Task CleanupAsync(
        CancellationToken cancellationToken = default)
    {
        await InitializeAsync(cancellationToken);

        var now = DateTimeOffset.UtcNow;

        var deliveredCutoff = now
            .AddHours(-Math.Max(1, _options.DeliveredRetentionHours))
            .ToString("O", CultureInfo.InvariantCulture);

        var deadLetterCutoff = now
            .AddDays(-Math.Max(1, _options.DeadLetterRetentionDays))
            .ToString("O", CultureInfo.InvariantCulture);

        await using var connection = await OpenAsync(cancellationToken);

        await using (var command = connection.CreateCommand())
        {
            command.CommandText =
                "DELETE FROM Outbox WHERE Status = 1 AND DeliveredAt < $cutoff;";
            command.Parameters.AddWithValue("$cutoff", deliveredCutoff);
            await command.ExecuteNonQueryAsync(cancellationToken);
        }

        await using (var command = connection.CreateCommand())
        {
            command.CommandText =
                "DELETE FROM Outbox WHERE Status = 2 AND CreatedAt < $cutoff;";
            command.Parameters.AddWithValue("$cutoff", deadLetterCutoff);
            await command.ExecuteNonQueryAsync(cancellationToken);
        }
    }

    private async Task<SqliteConnection> OpenAsync(
        CancellationToken cancellationToken)
    {
        var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(cancellationToken);

        await using var command = connection.CreateCommand();
        command.CommandText =
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA busy_timeout=10000;";
        await command.ExecuteNonQueryAsync(cancellationToken);

        return connection;
    }

    private static async Task<long> ScalarAsync(
        SqliteConnection connection,
        string sql,
        CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.CommandText = sql;
        var value = await command.ExecuteScalarAsync(cancellationToken);
        return value is long number ? number : 0;
    }

    private static string Truncate(string value, int maxLength) =>
        value.Length <= maxLength
            ? value
            : value[..maxLength];
}
