using Microsoft.Extensions.Logging.Abstractions;
using NetSentinel.WindowsAgent.Events;

namespace NetSentinel.WindowsAgent.Tests;

public sealed class EveJsonReaderTests
{
    private static EveJsonReader CreateReader(
        string path,
        string checkpoint,
        bool startFromBeginning = true) =>
        new(
            path,
            checkpoint,
            startFromBeginning,
            NullLogger<EveJsonReader>.Instance);

    [Fact]
    public async Task ReadAsync_ReturnsOnlyCompleteLinesAndKeepsPartialTail()
    {
        using var temp = new TempDirectory();
        var path = temp.File("eve.json");
        var checkpoint = temp.File("eve-checkpoint.json");

        await File.WriteAllTextAsync(path, "{\"one\":1}\n{\"two\":");

        using var reader = CreateReader(path, checkpoint);

        var first = await reader.ReadAsync(10, 1024 * 1024, CancellationToken.None);

        Assert.Single(first.Lines);
        Assert.Equal("{\"one\":1}", first.Lines[0]);
        Assert.True(first.ReachedEndOfFile);
        Assert.Equal(
            "{\"one\":1}\n".Length,
            first.ConsumedPosition);

        reader.Commit(first.ConsumedPosition);

        await File.AppendAllTextAsync(path, "2}\n");

        var second = await reader.ReadAsync(10, 1024 * 1024, CancellationToken.None);

        Assert.Single(second.Lines);
        Assert.Equal("{\"two\":2}", second.Lines[0]);
    }

    [Fact]
    public async Task ReadAsync_HonorsLineLimitWithoutLosingData()
    {
        using var temp = new TempDirectory();
        var path = temp.File("eve.json");
        var checkpoint = temp.File("eve-checkpoint.json");

        await File.WriteAllTextAsync(path, "a\nb\nc\n");

        using var reader = CreateReader(path, checkpoint);

        var first = await reader.ReadAsync(2, 1024 * 1024, CancellationToken.None);
        Assert.Equal(new[] { "a", "b" }, first.Lines);

        reader.Commit(first.ConsumedPosition);

        var second = await reader.ReadAsync(2, 1024 * 1024, CancellationToken.None);
        Assert.Equal(new[] { "c" }, second.Lines);
    }

    [Fact]
    public async Task Checkpoint_ResumesFromCommittedPositionInNewInstance()
    {
        using var temp = new TempDirectory();
        var path = temp.File("eve.json");
        var checkpoint = temp.File("eve-checkpoint.json");

        await File.WriteAllTextAsync(path, "one\ntwo\n");

        using (var first = CreateReader(path, checkpoint))
        {
            var batch = await first.ReadAsync(
                10,
                1024 * 1024,
                CancellationToken.None);

            Assert.Equal(new[] { "one", "two" }, batch.Lines);

            first.Commit(batch.ConsumedPosition);
        }

        Assert.True(File.Exists(checkpoint));

        await File.AppendAllTextAsync(path, "three\n");

        using var second = CreateReader(path, checkpoint, startFromBeginning: false);

        var resumed = await second.ReadAsync(
            10,
            1024 * 1024,
            CancellationToken.None);

        Assert.Equal(new[] { "three" }, resumed.Lines);
    }

    [Fact]
    public async Task ReadAsync_DetectsTruncationAndRestartsAtZero()
    {
        using var temp = new TempDirectory();
        var path = temp.File("eve.json");
        var checkpoint = temp.File("eve-checkpoint.json");

        await File.WriteAllTextAsync(path, "one\ntwo\n");

        using var reader = CreateReader(path, checkpoint);

        var initial = await reader.ReadAsync(
            10,
            1024 * 1024,
            CancellationToken.None);

        reader.Commit(initial.ConsumedPosition);

        await File.WriteAllTextAsync(path, "three\n");

        var afterTruncation = await reader.ReadAsync(
            10,
            1024 * 1024,
            CancellationToken.None);

        Assert.Equal(new[] { "three" }, afterTruncation.Lines);
        Assert.Equal("three\n".Length, afterTruncation.ConsumedPosition);
    }

    [Fact]
    public async Task ReadAsync_FinishesOldFileBeforeSwitchingAfterRotation()
    {
        using var temp = new TempDirectory();
        var path = temp.File("eve.json");
        var rotated = temp.File("eve.json.1");
        var checkpoint = temp.File("eve-checkpoint.json");

        await File.WriteAllTextAsync(path, "old-1\nold-2\n");
        File.SetCreationTimeUtc(path, DateTime.UtcNow.AddHours(-1));

        using var reader = CreateReader(path, checkpoint);

        var first = await reader.ReadAsync(
            1,
            1024 * 1024,
            CancellationToken.None);

        Assert.Equal(new[] { "old-1" }, first.Lines);
        reader.Commit(first.ConsumedPosition);

        File.Move(path, rotated);
        await File.WriteAllTextAsync(path, "new-1\n");

        var remainder = await reader.ReadAsync(
            10,
            1024 * 1024,
            CancellationToken.None);

        Assert.Equal(new[] { "old-2" }, remainder.Lines);
        reader.Commit(remainder.ConsumedPosition);

        var next = await reader.ReadAsync(
            10,
            1024 * 1024,
            CancellationToken.None);

        Assert.Equal(new[] { "new-1" }, next.Lines);
    }

    [Fact]
    public async Task ReadAsync_SwitchesToNewFileWhenOldTailIsIncomplete()
    {
        using var temp = new TempDirectory();
        var path = temp.File("eve.json");
        var rotated = temp.File("eve.json.1");
        var checkpoint = temp.File("eve-checkpoint.json");

        await File.WriteAllTextAsync(path, "old-1\n{\"partial\":");
        File.SetCreationTimeUtc(path, DateTime.UtcNow.AddHours(-1));

        using var reader = CreateReader(path, checkpoint);

        var first = await reader.ReadAsync(
            10,
            1024 * 1024,
            CancellationToken.None);

        Assert.Equal(new[] { "old-1" }, first.Lines);
        reader.Commit(first.ConsumedPosition);

        File.Move(path, rotated);
        await File.WriteAllTextAsync(path, "new-1\n");

        var afterRotation = await reader.ReadAsync(
            10,
            1024 * 1024,
            CancellationToken.None);

        Assert.Equal(new[] { "new-1" }, afterRotation.Lines);
    }

    [Fact]
    public async Task ReadAsync_WithoutCheckpointSkipsExistingContentByDefault()
    {
        using var temp = new TempDirectory();
        var path = temp.File("eve.json");
        var checkpoint = temp.File("eve-checkpoint.json");

        await File.WriteAllTextAsync(path, "pre-existing\n");

        using var reader = CreateReader(path, checkpoint, startFromBeginning: false);

        var initial = await reader.ReadAsync(
            10,
            1024 * 1024,
            CancellationToken.None);

        Assert.Empty(initial.Lines);
        Assert.Equal("pre-existing\n".Length, reader.Position);

        await File.AppendAllTextAsync(path, "after\n");

        var next = await reader.ReadAsync(
            10,
            1024 * 1024,
            CancellationToken.None);

        Assert.Equal(new[] { "after" }, next.Lines);
    }

    [Fact]
    public async Task ReadAsync_StartFromBeginningReadsExistingContent()
    {
        using var temp = new TempDirectory();
        var path = temp.File("eve.json");
        var checkpoint = temp.File("eve-checkpoint.json");

        await File.WriteAllTextAsync(path, "existing\n");

        using var reader = CreateReader(path, checkpoint);

        var batch = await reader.ReadAsync(
            10,
            1024 * 1024,
            CancellationToken.None);

        Assert.Equal(new[] { "existing" }, batch.Lines);
    }

    [Fact]
    public async Task ReadAsync_MissingFileReturnsEmptyBatchWithoutError()
    {
        using var temp = new TempDirectory();
        var checkpoint = temp.File("eve-checkpoint.json");

        using var reader = CreateReader(
            temp.File("missing.json"),
            checkpoint);

        var batch = await reader.ReadAsync(
            10,
            1024 * 1024,
            CancellationToken.None);

        Assert.Empty(batch.Lines);
        Assert.True(batch.ReachedEndOfFile);
    }

    [Fact]
    public async Task ReadAsync_SkipsOversizedLineAndContinues()
    {
        using var temp = new TempDirectory();
        var path = temp.File("eve.json");
        var checkpoint = temp.File("eve-checkpoint.json");

        var oversized = new string('x', 1024 * 1024 + 100);

        await File.WriteAllTextAsync(
            path,
            oversized + "\nafter\n");

        using var reader = CreateReader(path, checkpoint);

        var batch = await reader.ReadAsync(
            10,
            2 * 1024 * 1024,
            CancellationToken.None);

        Assert.Contains("after", batch.Lines);
        Assert.DoesNotContain(oversized, batch.Lines);
        Assert.False(string.IsNullOrWhiteSpace(reader.LastError));
    }
}
