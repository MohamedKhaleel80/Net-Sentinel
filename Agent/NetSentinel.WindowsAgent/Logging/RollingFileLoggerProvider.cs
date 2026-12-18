using System.Text;
using System.Threading.Channels;

namespace NetSentinel.WindowsAgent.Logging;

public sealed class RollingFileLoggerProvider : ILoggerProvider
{
    private readonly string _path;
    private readonly long _maxFileSizeBytes;
    private readonly int _retainedFiles;
    private readonly LogLevel _minimumLevel;
    private readonly Channel<LogEntry> _channel;
    private readonly Task _writerTask;
    private readonly object _writeGate = new();
    private StreamWriter? _writer;
    private int _unavailable;
    private bool _disposed;

    public RollingFileLoggerProvider(
        string path,
        long maxFileSizeBytes,
        int retainedFiles,
        string minimumLevel)
    {
        _path = Path.GetFullPath(path);
        _maxFileSizeBytes = Math.Max(1024 * 1024, maxFileSizeBytes);
        _retainedFiles = Math.Clamp(retainedFiles, 1, 50);
        _minimumLevel = ParseLevel(minimumLevel);

        _channel = Channel.CreateBounded<LogEntry>(
            new BoundedChannelOptions(10_000)
            {
                FullMode = BoundedChannelFullMode.DropOldest,
                SingleReader = true,
                SingleWriter = false
            });

        _writerTask = Task.Run(WriteLoopAsync);
    }

    public ILogger CreateLogger(string categoryName) =>
        new FileLogger(this, categoryName, _minimumLevel);

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _channel.Writer.TryComplete();

        try
        {
            _writerTask.Wait(TimeSpan.FromSeconds(5));
        }
        catch (AggregateException)
        {
            // Shutdown must not throw.
        }

        lock (_writeGate)
        {
            _writer?.Dispose();
            _writer = null;
        }
    }

    internal void Enqueue(
        LogLevel level,
        string category,
        string message,
        Exception? exception)
    {
        if (Volatile.Read(ref _unavailable) == 1)
        {
            return;
        }

        _channel.Writer.TryWrite(
            new LogEntry(
                DateTimeOffset.UtcNow,
                level,
                category,
                message,
                exception));
    }

    private async Task WriteLoopAsync()
    {
        try
        {
            await foreach (var entry in _channel.Reader.ReadAllAsync())
            {
                WriteEntry(entry);
            }
        }
        catch (Exception)
        {
            Interlocked.Exchange(ref _unavailable, 1);
        }
        finally
        {
            lock (_writeGate)
            {
                try
                {
                    _writer?.Flush();
                    _writer?.Dispose();
                }
                catch
                {
                    // Ignore shutdown I/O failures.
                }

                _writer = null;
            }
        }
    }

    private void WriteEntry(LogEntry entry)
    {
        var builder = new StringBuilder();
        builder.Append(entry.Timestamp.ToString("O"))
            .Append(" [")
            .Append(LevelText(entry.Level))
            .Append("] ")
            .Append(entry.Category)
            .Append(": ")
            .Append(entry.Message);

        if (entry.Exception != null)
        {
            builder.AppendLine()
                .Append(entry.Exception);
        }

        builder.AppendLine();
        var text = builder.ToString();
        var bytes = Encoding.UTF8.GetByteCount(text);

        lock (_writeGate)
        {
            try
            {
                RotateIfNeeded(bytes);

                if (_writer == null)
                {
                    var directory = Path.GetDirectoryName(_path);

                    if (!string.IsNullOrWhiteSpace(directory))
                    {
                        Directory.CreateDirectory(directory);
                    }

                    var stream = new FileStream(
                        _path,
                        FileMode.Append,
                        FileAccess.Write,
                        FileShare.Read,
                        16 * 1024,
                        FileOptions.SequentialScan);

                    _writer = new StreamWriter(stream, new UTF8Encoding(false))
                    {
                        AutoFlush = true
                    };
                }

                _writer.Write(text);
            }
            catch (Exception)
            {
                Interlocked.Exchange(ref _unavailable, 1);

                try
                {
                    _writer?.Dispose();
                }
                catch
                {
                    // Ignore.
                }

                _writer = null;
            }
        }
    }

    private void RotateIfNeeded(int incomingBytes)
    {
        if (!File.Exists(_path))
        {
            return;
        }

        var length = new FileInfo(_path).Length;

        if (length + incomingBytes <= _maxFileSizeBytes)
        {
            return;
        }

        _writer?.Flush();
        _writer?.Dispose();
        _writer = null;

        for (var index = _retainedFiles - 1; index >= 1; index--)
        {
            var source = $"{_path}.{index}";
            var destination = $"{_path}.{index + 1}";

            if (File.Exists(source))
            {
                File.Move(source, destination, overwrite: true);
            }
        }

        File.Move(_path, $"{_path}.1", overwrite: true);
    }

    private static LogLevel ParseLevel(string value) =>
        Enum.TryParse<LogLevel>(value, ignoreCase: true, out var level)
            ? level
            : LogLevel.Information;

    private static string LevelText(LogLevel level) =>
        level switch
        {
            LogLevel.Trace => "Trace",
            LogLevel.Debug => "Debug",
            LogLevel.Information => "Information",
            LogLevel.Warning => "Warning",
            LogLevel.Error => "Error",
            LogLevel.Critical => "Critical",
            _ => "None"
        };

    private sealed record LogEntry(
        DateTimeOffset Timestamp,
        LogLevel Level,
        string Category,
        string Message,
        Exception? Exception);

    private sealed class FileLogger : ILogger
    {
        private readonly RollingFileLoggerProvider _provider;
        private readonly string _category;
        private readonly LogLevel _minimumLevel;

        public FileLogger(
            RollingFileLoggerProvider provider,
            string category,
            LogLevel minimumLevel)
        {
            _provider = provider;
            _category = category;
            _minimumLevel = minimumLevel;
        }

        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) =>
            logLevel != LogLevel.None && logLevel >= _minimumLevel;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter)
        {
            if (!IsEnabled(logLevel))
            {
                return;
            }

            _provider.Enqueue(
                logLevel,
                _category,
                formatter(state, exception),
                exception);
        }
    }
}
