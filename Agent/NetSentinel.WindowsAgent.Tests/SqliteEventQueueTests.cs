using Microsoft.Data.Sqlite;
using NetSentinel.WindowsAgent.Queue;

namespace NetSentinel.WindowsAgent.Tests;

public sealed class SqliteEventQueueTests
{
    [Fact]
    public async Task Enqueue_DeduplicatesByFingerprint()
    {
        using var temp = new TempDirectory();
        var queue = TestEvents.Queue(
            TestOptions.Agent(temp.File("outbox.db")));

        var first = await queue.EnqueueAsync(
            new[] { TestEvents.Pending("fingerprint-1") });

        var duplicate = await queue.EnqueueAsync(
            new[] { TestEvents.Pending("fingerprint-1") });

        var stats = await queue.GetStatsAsync();

        Assert.Equal(1, first);
        Assert.Equal(0, duplicate);
        Assert.Equal(1L, stats.Pending);
        Assert.Equal(0L, stats.DeadLetter);
        Assert.Equal(0L, stats.Delivered);
    }

    [Fact]
    public async Task GetPending_ReturnsEventsInInsertionOrder()
    {
        using var temp = new TempDirectory();
        var queue = TestEvents.Queue(
            TestOptions.Agent(temp.File("outbox.db")));

        await queue.EnqueueAsync(
            new[]
            {
                TestEvents.Pending("second"),
                TestEvents.Pending("first")
            });

        var pending = await queue.GetPendingAsync(10);

        Assert.Equal(2, pending.Count);
        Assert.Equal("second", pending[0].Fingerprint);
        Assert.Equal("first", pending[1].Fingerprint);
        Assert.Equal(0, pending[0].Attempts);
    }

    [Fact]
    public async Task GetPending_RespectsBatchLimit()
    {
        using var temp = new TempDirectory();
        var queue = TestEvents.Queue(
            TestOptions.Agent(temp.File("outbox.db")));

        await queue.EnqueueAsync(
            Enumerable.Range(0, 5)
                .Select(index => TestEvents.Pending($"fp-{index}"))
                .ToList());

        var pending = await queue.GetPendingAsync(2);

        Assert.Equal(2, pending.Count);
    }

    [Fact]
    public async Task MarkRetry_HidesEventUntilNextAttemptAndTracksAttempts()
    {
        using var temp = new TempDirectory();
        var queue = TestEvents.Queue(
            TestOptions.Agent(temp.File("outbox.db")));

        await queue.EnqueueAsync(
            new[] { TestEvents.Pending("retry-me") });

        var pending = await queue.GetPendingAsync(10);

        await queue.MarkRetryAsync(
            new[] { pending[0].Id },
            "backend unavailable",
            1,
            DateTimeOffset.UtcNow.AddMinutes(5));

        Assert.Empty(await queue.GetPendingAsync(10));

        await queue.MarkRetryAsync(
            new[] { pending[0].Id },
            "backend unavailable",
            2,
            DateTimeOffset.UtcNow.AddMinutes(-1));

        var retried = await queue.GetPendingAsync(10);

        Assert.Single(retried);
        Assert.Equal(2, retried[0].Attempts);
    }

    [Fact]
    public async Task MarkDelivered_RemovesEventFromPending()
    {
        using var temp = new TempDirectory();
        var queue = TestEvents.Queue(
            TestOptions.Agent(temp.File("outbox.db")));

        await queue.EnqueueAsync(
            new[] { TestEvents.Pending("deliver-me") });

        var pending = await queue.GetPendingAsync(10);

        await queue.MarkDeliveredAsync(new[] { pending[0].Id });

        var stats = await queue.GetStatsAsync();

        Assert.Empty(await queue.GetPendingAsync(10));
        Assert.Equal(0L, stats.Pending);
        Assert.Equal(1L, stats.Delivered);
    }

    [Fact]
    public async Task MarkDeadLetter_RetainsEventWithoutRedelivery()
    {
        using var temp = new TempDirectory();
        var queue = TestEvents.Queue(
            TestOptions.Agent(temp.File("outbox.db")));

        await queue.EnqueueAsync(
            new[] { TestEvents.Pending("bad-event") });

        var pending = await queue.GetPendingAsync(10);

        await queue.MarkDeadLetterAsync(
            pending[0].Id,
            "permanently invalid");

        var stats = await queue.GetStatsAsync();

        Assert.Empty(await queue.GetPendingAsync(10));
        Assert.Equal(0L, stats.Pending);
        Assert.Equal(1L, stats.DeadLetter);
    }

    [Fact]
    public async Task Enqueue_RefusesToExceedConfiguredPendingCapacity()
    {
        using var temp = new TempDirectory();
        var options = TestOptions.Agent(temp.File("outbox.db"));
        options.Queue.MaxPendingEvents = 100;

        var queue = TestEvents.Queue(options);

        await queue.EnqueueAsync(
            Enumerable.Range(0, 100)
                .Select(index => TestEvents.Pending($"capacity-{index}"))
                .ToList());

        await Assert.ThrowsAsync<QueueCapacityExceededException>(
            () => queue.EnqueueAsync(
                new[] { TestEvents.Pending("over-capacity") }));

        Assert.Equal(100L, (await queue.GetStatsAsync()).Pending);
    }

    [Fact]
    public async Task Queue_SurvivesProcessRestart()
    {
        using var temp = new TempDirectory();
        var path = temp.File("outbox.db");
        var options = TestOptions.Agent(path);

        var first = TestEvents.Queue(options);

        await first.EnqueueAsync(
            new[] { TestEvents.Pending("durable") });

        var second = TestEvents.Queue(options);
        var pending = await second.GetPendingAsync(10);

        Assert.Single(pending);
        Assert.Equal("durable", pending[0].Fingerprint);
    }

    [Fact]
    public async Task GetPending_QuarantinesCorruptPayloadAsDeadLetter()
    {
        using var temp = new TempDirectory();
        var path = temp.File("outbox.db");
        var queue = TestEvents.Queue(TestOptions.Agent(path));

        await queue.EnqueueAsync(
            new[] { TestEvents.Pending("corrupt") });

        await using (var connection = new SqliteConnection(
            $"Data Source={path};Pooling=False"))
        {
            await connection.OpenAsync();

            await using var command = connection.CreateCommand();
            command.CommandText =
                "UPDATE Outbox SET Payload = 'this is not json' WHERE Status = 0;";
            await command.ExecuteNonQueryAsync();
        }

        Assert.Empty(await queue.GetPendingAsync(10));

        var stats = await queue.GetStatsAsync();

        Assert.Equal(0L, stats.Pending);
        Assert.Equal(1L, stats.DeadLetter);
    }

    [Fact]
    public async Task Cleanup_DeletesOnlyExpiredDeliveredAndDeadLetterRows()
    {
        using var temp = new TempDirectory();
        var path = temp.File("outbox.db");
        var queue = TestEvents.Queue(TestOptions.Agent(path));

        await queue.EnqueueAsync(
            new[]
            {
                TestEvents.Pending("delivered"),
                TestEvents.Pending("dead"),
                TestEvents.Pending("still-pending")
            });

        var pending = await queue.GetPendingAsync(10);

        await queue.MarkDeliveredAsync(new[] { pending[0].Id });
        await queue.MarkDeadLetterAsync(pending[1].Id, "bad");

        await using (var connection = new SqliteConnection(
            $"Data Source={path};Pooling=False"))
        {
            await connection.OpenAsync();

            await using var command = connection.CreateCommand();
            command.CommandText =
                """
                UPDATE Outbox
                SET DeliveredAt = '2000-01-01T00:00:00.0000000+00:00'
                WHERE Status = 1;
                UPDATE Outbox
                SET CreatedAt = '2000-01-01T00:00:00.0000000+00:00'
                WHERE Status = 2;
                """;
            await command.ExecuteNonQueryAsync();
        }

        await queue.CleanupAsync();

        var stats = await queue.GetStatsAsync();

        Assert.Equal(1L, stats.Pending);
        Assert.Equal(0L, stats.Delivered);
        Assert.Equal(0L, stats.DeadLetter);
    }
}
