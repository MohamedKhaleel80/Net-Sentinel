using System.Text.Json;
using NetSentinel.WindowsAgent.Configuration;

namespace NetSentinel.WindowsAgent.Tests;

public sealed class AgentRuntimePathsTests
{
    private static AgentOptions OptionsFor(string dataRoot)
    {
        var options = TestOptions.Agent();
        options.DataRoot = dataRoot;
        options.StateDirectory = "Agent";
        options.Queue.Path = "Agent\\outbox.db";
        options.Logging.FilePath = "Agent\\logs\\agent.log";
        options.Backend.ApiKeyProtectedFile = "Agent\\ids-api-key.bin";
        options.Suricata.ConfigPath = "Suricata\\suricata.yaml";
        options.Suricata.RulesDirectory = "Suricata\\rules";
        options.Suricata.LogDirectory = "Suricata\\logs";
        options.Suricata.EveJsonPath = "Suricata\\logs\\eve.json";
        options.Suricata.PidFilePath = "Suricata\\suricata.pid";
        options.Suricata.ExecutablePath =
            "C:\\Program Files\\Suricata\\suricata.exe";

        return options;
    }

    [Fact]
    public void ResolveAndApply_RebasesEveryPersistentPathUnderDataRoot()
    {
        using var temp = new TempDirectory();
        var dataRoot = temp.File("root");
        var installDirectory = temp.File("install");
        Directory.CreateDirectory(installDirectory);

        var options = OptionsFor(dataRoot);

        var paths = AgentPathResolver.ResolveAndApply(
            options,
            installDirectory);

        Assert.Equal(Path.GetFullPath(dataRoot), paths.DataRoot, ignoreCase: true);

        Assert.Equal(
            Path.Combine(dataRoot, "Agent", "outbox.db"),
            paths.QueuePath,
            ignoreCase: true);

        Assert.Equal(
            Path.Combine(dataRoot, "Agent", "eve-checkpoint.json"),
            paths.CheckpointPath,
            ignoreCase: true);

        Assert.Equal(
            Path.Combine(dataRoot, "Agent", "interface-selection.json"),
            paths.InterfaceSelectionPath,
            ignoreCase: true);

        Assert.Equal(
            Path.Combine(dataRoot, "Agent", "logs", "agent.log"),
            paths.AgentLogPath,
            ignoreCase: true);

        Assert.Equal(
            Path.Combine(dataRoot, "Agent", "ids-api-key.bin"),
            paths.ApiKeyProtectedFile,
            ignoreCase: true);

        Assert.Equal(
            Path.Combine(dataRoot, "Suricata", "logs"),
            paths.SuricataLogDirectory,
            ignoreCase: true);

        Assert.Equal(
            Path.Combine(dataRoot, "Suricata", "logs", "eve.json"),
            paths.EveJsonPath,
            ignoreCase: true);

        Assert.Equal(
            Path.Combine(dataRoot, "Suricata", "suricata.pid"),
            paths.SuricataPidPath,
            ignoreCase: true);

        Assert.Equal(paths.QueuePath, options.Queue.Path, ignoreCase: true);
        Assert.Equal(paths.AgentLogPath, options.Logging.FilePath, ignoreCase: true);
    }

    [Fact]
    public void ResolveAndApply_DoesNotDependOnTheProcessBaseDirectory()
    {
        using var temp = new TempDirectory();
        var dataRoot = temp.File("root");
        var firstBase = temp.File("install-a");
        var secondBase = temp.File("install-b");
        Directory.CreateDirectory(firstBase);
        Directory.CreateDirectory(secondBase);

        var first = AgentPathResolver.ResolveAndApply(
            OptionsFor(dataRoot),
            firstBase);

        var second = AgentPathResolver.ResolveAndApply(
            OptionsFor(dataRoot),
            secondBase);

        Assert.Equal(first.QueuePath, second.QueuePath, ignoreCase: true);
        Assert.Equal(first.CheckpointPath, second.CheckpointPath, ignoreCase: true);
        Assert.Equal(first.AgentLogPath, second.AgentLogPath, ignoreCase: true);
    }

    [Fact]
    public void ResolveAndApply_RejectsRelativeDataRoot()
    {
        using var temp = new TempDirectory();
        var options = OptionsFor("data");

        var error = Assert.Throws<InvalidOperationException>(
            () => AgentPathResolver.ResolveAndApply(options, temp.Path));

        Assert.Contains("absolute path", error.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("DataRoot", error.Message);
    }

    [Fact]
    public void ResolveAndApply_RejectsDataRootInsideInstallDirectory()
    {
        using var temp = new TempDirectory();
        var installDirectory = temp.File("install");
        Directory.CreateDirectory(installDirectory);
        var options = OptionsFor(Path.Combine(installDirectory, "data"));

        var error = Assert.Throws<InvalidOperationException>(
            () => AgentPathResolver.ResolveAndApply(options, installDirectory));

        Assert.Contains("installation", error.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("DataRoot", error.Message);
    }

    [Fact]
    public void ResolveAndApply_RejectsPersistentPathOutsideDataRoot()
    {
        using var temp = new TempDirectory();
        var dataRoot = temp.File("root");
        var installDirectory = temp.File("install");
        Directory.CreateDirectory(installDirectory);
        var options = OptionsFor(dataRoot);
        options.Queue.Path = Path.Combine(temp.Path, "outside", "outbox.db");

        var error = Assert.Throws<InvalidOperationException>(
            () => AgentPathResolver.ResolveAndApply(options, installDirectory));

        Assert.Contains("outside Agent:DataRoot", error.Message);
        Assert.Contains("Queue:Path", error.Message);
    }

    [Fact]
    public void ResolveAndApply_RejectsPathTraversalOutsideDataRoot()
    {
        using var temp = new TempDirectory();
        var dataRoot = temp.File("root");
        var installDirectory = temp.File("install");
        Directory.CreateDirectory(installDirectory);
        var options = OptionsFor(dataRoot);
        options.Logging.FilePath = "..\\escaped\\agent.log";

        var error = Assert.Throws<InvalidOperationException>(
            () => AgentPathResolver.ResolveAndApply(options, installDirectory));

        Assert.Contains("outside Agent:DataRoot", error.Message);
        Assert.Contains("Logging:FilePath", error.Message);
    }

    [Fact]
    public void PrepareDirectories_CreatesTheLayoutAndSecretFreeDiagnostics()
    {
        using var temp = new TempDirectory();
        var dataRoot = temp.File("root");
        var installDirectory = temp.File("install");
        Directory.CreateDirectory(installDirectory);

        var options = OptionsFor(dataRoot);
        var paths = AgentPathResolver.ResolveAndApply(
            options,
            installDirectory);

        AgentPathResolver.PrepareDirectories(paths);
        AgentPathResolver.PrepareDirectories(paths);

        Assert.True(Directory.Exists(paths.DataRoot));
        Assert.True(Directory.Exists(paths.StateDirectory));
        Assert.True(Directory.Exists(Path.GetDirectoryName(paths.QueuePath)));
        Assert.True(Directory.Exists(Path.GetDirectoryName(paths.AgentLogPath)));
        Assert.True(Directory.Exists(paths.SuricataLogDirectory));
        Assert.True(Directory.Exists(Path.GetDirectoryName(paths.EveJsonPath)));
        Assert.True(Directory.Exists(Path.GetDirectoryName(paths.SuricataPidPath)));
        Assert.True(Directory.Exists(Path.GetDirectoryName(paths.ApiKeyProtectedFile)));

        var diagnosticsPath = Path.Combine(
            dataRoot,
            AgentPathResolver.DiagnosticsFileName);

        Assert.True(File.Exists(diagnosticsPath));

        using var document = JsonDocument.Parse(
            File.ReadAllText(diagnosticsPath));

        var root = document.RootElement;
        Assert.Equal(
            Path.GetFullPath(dataRoot),
            root.GetProperty("DataRoot").GetString(),
            ignoreCase: true);

        Assert.Equal(
            paths.QueuePath,
            root.GetProperty("QueuePath").GetString(),
            ignoreCase: true);

        Assert.Contains("CheckpointPath", root.EnumerateObject().Select(x => x.Name));
        Assert.Contains("EveJsonPath", root.EnumerateObject().Select(x => x.Name));
        Assert.Contains("DeadLetterStore", root.EnumerateObject().Select(x => x.Name));

        var diagnosticsText = File.ReadAllText(diagnosticsPath);
        Assert.DoesNotContain("\"ApiKey\":", diagnosticsText);
        Assert.DoesNotContain("test-ids-api-key", diagnosticsText);
    }

    [Fact]
    public void PrepareDirectories_ReportsAnUnusableDataRootClearly()
    {
        using var temp = new TempDirectory();
        var installDirectory = temp.File("install");
        Directory.CreateDirectory(installDirectory);
        var blockedRoot = temp.File("blocked-root");
        File.WriteAllText(blockedRoot, "not a directory");

        var options = OptionsFor(blockedRoot);
        var paths = AgentPathResolver.ResolveAndApply(options, installDirectory);

        var error = Assert.Throws<InvalidOperationException>(
            () => AgentPathResolver.PrepareDirectories(paths));

        Assert.Contains(
            "cannot create or access required data directory",
            error.Message,
            StringComparison.OrdinalIgnoreCase);

        Assert.Contains(blockedRoot, error.Message);
    }

    [Fact]
    public async Task Services_IgnoreWorkingDirectoryChangesAndPersistUnderDataRoot()
    {
        using var temp = new TempDirectory();
        var dataRoot = temp.File("custom-data-root");
        var cwdOne = temp.File("cwd-one");
        var cwdTwo = temp.File("cwd-two");
        var installDirectory = temp.File("install");
        Directory.CreateDirectory(cwdOne);
        Directory.CreateDirectory(cwdTwo);
        Directory.CreateDirectory(installDirectory);

        var originalCwd = Directory.GetCurrentDirectory();

        try
        {
            Directory.SetCurrentDirectory(cwdOne);

            var optionsOne = OptionsFor(dataRoot);
            optionsOne.Suricata.StartFromBeginningOnFirstRun = true;
            var pathsOne = AgentPathResolver.ResolveAndApply(
                optionsOne,
                installDirectory);
            AgentPathResolver.PrepareDirectories(pathsOne);

            await File.WriteAllTextAsync(
                pathsOne.EveJsonPath,
                TestEvents.AlertJson.Trim() + "\n");

            var queueOne = new NetSentinel.WindowsAgent.Queue.SqliteEventQueue(
                TestOptions.Wrapped(optionsOne),
                Microsoft.Extensions.Logging.Abstractions.NullLogger<
                    NetSentinel.WindowsAgent.Queue.SqliteEventQueue>.Instance);

            using (var readerOne = new NetSentinel.WindowsAgent.Events.EveJsonReader(
                TestOptions.Wrapped(optionsOne),
                Microsoft.Extensions.Logging.Abstractions.NullLogger<
                    NetSentinel.WindowsAgent.Events.EveJsonReader>.Instance))
            {
                var batch = await readerOne.ReadAsync(
                    10,
                    1024 * 1024,
                    CancellationToken.None);

                Assert.Single(batch.Lines);
                Assert.True(
                    NetSentinel.WindowsAgent.Events.EveEventFactory.TryParse(
                        batch.Lines[0],
                        out var evt,
                        out _));

                var agentEvent = evt!.ToAgentEvent(optionsOne.SensorId, "suricata");
                Assert.False(string.IsNullOrWhiteSpace(agentEvent.Fingerprint));
                await queueOne.EnqueueAsync(new[]
                {
                    new NetSentinel.WindowsAgent.Queue.PendingEvent(
                        agentEvent.Fingerprint!,
                        evt.EventType,
                        DateTimeOffset.UtcNow,
                        agentEvent)
                });
                readerOne.Commit(batch.ConsumedPosition);
            }

            Assert.True(File.Exists(pathsOne.QueuePath));
            Assert.True(File.Exists(pathsOne.CheckpointPath));
            Assert.False(File.Exists(Path.Combine(cwdOne, "Agent", "outbox.db")));

            // Change working directory and re-open with fresh relative options
            Directory.SetCurrentDirectory(cwdTwo);

            var optionsTwo = OptionsFor(dataRoot);
            var pathsTwo = AgentPathResolver.ResolveAndApply(
                optionsTwo,
                installDirectory);

            var queueTwo = new NetSentinel.WindowsAgent.Queue.SqliteEventQueue(
                TestOptions.Wrapped(optionsTwo),
                Microsoft.Extensions.Logging.Abstractions.NullLogger<
                    NetSentinel.WindowsAgent.Queue.SqliteEventQueue>.Instance);

            var stats = await queueTwo.GetStatsAsync();
            Assert.Equal(1L, stats.Pending);
            Assert.False(File.Exists(Path.Combine(cwdTwo, "Agent", "outbox.db")));

            // Appending a second line resumes from previous checkpoint
            await File.AppendAllTextAsync(
                pathsTwo.EveJsonPath,
                "{\"timestamp\":\"2024-01-02T03:05:05.123456+0000\",\"event_type\":\"dns\"}\n");

            using var readerTwo = new NetSentinel.WindowsAgent.Events.EveJsonReader(
                TestOptions.Wrapped(optionsTwo),
                Microsoft.Extensions.Logging.Abstractions.NullLogger<
                    NetSentinel.WindowsAgent.Events.EveJsonReader>.Instance);

            var resumedBatch = await readerTwo.ReadAsync(
                10,
                1024 * 1024,
                CancellationToken.None);

            Assert.Single(resumedBatch.Lines);
            Assert.Contains("\"event_type\":\"dns\"", resumedBatch.Lines[0]);
        }
        finally
        {
            Directory.SetCurrentDirectory(originalCwd);
        }
    }

    [Fact]
    public void Services_ResolveRelativePathsAgainstDataRootEvenWithoutResolveAndApply()
    {
        using var temp = new TempDirectory();
        var dataRoot = temp.File("isolated-root");
        var options = OptionsFor(dataRoot);

        var queue = new NetSentinel.WindowsAgent.Queue.SqliteEventQueue(
            TestOptions.Wrapped(options),
            Microsoft.Extensions.Logging.Abstractions.NullLogger<
                NetSentinel.WindowsAgent.Queue.SqliteEventQueue>.Instance);

        Assert.Equal(
            Path.GetFullPath(Path.Combine(dataRoot, "Agent", "outbox.db")),
            queue.DatabasePath,
            ignoreCase: true);
    }
}
