using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;
using NetSentinel.WindowsAgent.Configuration;

namespace NetSentinel.WindowsAgent.Events;

public sealed record EveReadBatch(
    IReadOnlyList<string> Lines,
    long ConsumedPosition,
    bool ReachedEndOfFile);

/// <summary>
/// Incremental EVE JSON reader. Reads only complete newline-terminated lines,
/// keeps a durable byte checkpoint, handles truncation and rotation, and never
/// advances the checkpoint until the caller confirms the corresponding events
/// were durably queued.
/// </summary>
public sealed class EveJsonReader : IDisposable
{
    private const int BufferSize = 64 * 1024;
    private const int MaxLineBytes = 1024 * 1024;

    private readonly string _path;
    private readonly string _checkpointPath;
    private readonly bool _startFromBeginning;
    private readonly ILogger<EveJsonReader> _logger;
    private readonly object _gate = new();

    private FileStream? _stream;
    private DateTime _openCreationUtc;
    private string? _openFileId;
    private long _position;
    private string? _lastError;

    public EveJsonReader(
        IOptions<AgentOptions> options,
        ILogger<EveJsonReader> logger)
        : this(
            AgentPathResolver.ResolveAgainstDataRoot(
                options.Value,
                options.Value.Suricata.EveJsonPath,
                "Agent:Suricata:EveJsonPath"),
            System.IO.Path.Combine(
                AgentPathResolver.ResolveAgainstDataRoot(
                    options.Value,
                    options.Value.StateDirectory,
                    "Agent:StateDirectory"),
                "eve-checkpoint.json"),
            options.Value.Suricata.StartFromBeginningOnFirstRun,
            logger)
    {
    }

    public EveJsonReader(
        string path,
        string checkpointPath,
        bool startFromBeginning,
        ILogger<EveJsonReader> logger)
    {
        _path = System.IO.Path.GetFullPath(path);
        _checkpointPath = System.IO.Path.GetFullPath(checkpointPath);
        _startFromBeginning = startFromBeginning;
        _logger = logger;

        var checkpointDirectory = System.IO.Path.GetDirectoryName(_checkpointPath);

        if (!string.IsNullOrWhiteSpace(checkpointDirectory))
        {
            Directory.CreateDirectory(checkpointDirectory);
        }
    }

    public string Path => _path;

    public long Position
    {
        get
        {
            lock (_gate)
            {
                return _position;
            }
        }
    }

    public string? LastError
    {
        get
        {
            lock (_gate)
            {
                return _lastError;
            }
        }
    }

    public async Task<EveReadBatch> ReadAsync(
        int maxLines,
        int maxBytes,
        CancellationToken cancellationToken)
    {
        lock (_gate)
        {
            EnsureOpen();
        }

        if (_stream == null)
        {
            return new EveReadBatch(
                Array.Empty<string>(),
                _position,
                true);
        }

        var lines = new List<string>();
        var lineBuffer = new MemoryStream();
        var readBuffer = new byte[BufferSize];
        var scanPosition = _position;
        var consumed = _position;
        var totalRead = 0;
        var discardingOversizedLine = false;
        var reachedEof = false;

        try
        {
            while (lines.Count < maxLines && totalRead < maxBytes)
            {
                _stream.Seek(scanPosition, SeekOrigin.Begin);

                var read = await _stream.ReadAsync(
                    readBuffer.AsMemory(0, readBuffer.Length),
                    cancellationToken);

                if (read == 0)
                {
                    reachedEof = true;
                    break;
                }

                totalRead += read;
                var index = 0;

                while (index < read && lines.Count < maxLines)
                {
                    var newline = Array.IndexOf(
                        readBuffer,
                        (byte)'\n',
                        index,
                        read - index);

                    if (newline < 0)
                    {
                        if (!discardingOversizedLine)
                        {
                            lineBuffer.Write(
                                readBuffer,
                                index,
                                read - index);

                            if (lineBuffer.Length > MaxLineBytes)
                            {
                                _logger.LogWarning(
                                    "An EVE line exceeded {MaxLineBytes} bytes and is being skipped.",
                                    MaxLineBytes);

                                lineBuffer.SetLength(0);
                                discardingOversizedLine = true;
                                _lastError =
                                    "An oversized EVE line was skipped.";
                            }
                        }

                        index = read;
                        break;
                    }

                    var segmentLength = newline - index;

                    if (!discardingOversizedLine &&
                        lineBuffer.Length + segmentLength <= MaxLineBytes)
                    {
                        lineBuffer.Write(
                            readBuffer,
                            index,
                            segmentLength);

                        var bytes = lineBuffer.ToArray();
                        lineBuffer.SetLength(0);

                        var length = bytes.Length;

                        if (length > 0 && bytes[length - 1] == (byte)'\r')
                        {
                            length--;
                        }

                        if (length > 0)
                        {
                            lines.Add(
                                Encoding.UTF8.GetString(bytes, 0, length));
                        }
                    }
                    else
                    {
                        if (!discardingOversizedLine)
                        {
                            _logger.LogWarning(
                                "An EVE line exceeded {MaxLineBytes} bytes and is being skipped.",
                                MaxLineBytes);

                            _lastError =
                                "An oversized EVE line was skipped.";
                        }

                        lineBuffer.SetLength(0);
                        discardingOversizedLine = false;
                    }

                    consumed = scanPosition + newline + 1;
                    index = newline + 1;
                }

                scanPosition += read;

                if (read < readBuffer.Length)
                {
                    // Reached the current EOF. A later poll will read new
                    // bytes; an incomplete trailing line is deliberately not
                    // consumed.
                    reachedEof = true;
                    break;
                }
            }
        }
        catch (IOException ex)
        {
            _lastError = "EVE file read failed: " + ex.Message;
            _logger.LogWarning(
                ex,
                "EVE file read failed. Unread data remains at position {Position}.",
                _position);

            return new EveReadBatch(
                lines,
                consumed,
                false);
        }
        catch (UnauthorizedAccessException ex)
        {
            _lastError = "EVE file access was denied: " + ex.Message;
            _logger.LogWarning(
                ex,
                "EVE file access was denied. Check the service account permissions.");
            return new EveReadBatch(
                lines,
                consumed,
                false);
        }

        return new EveReadBatch(
            lines,
            consumed,
            reachedEof);
    }

    /// <summary>
    /// Advances the durable checkpoint. Call only after all complete lines in
    /// the batch have been committed to the local outbox.
    /// </summary>
    public void Commit(long consumedPosition)
    {
        lock (_gate)
        {
            _position = consumedPosition;
        }

        try
        {
            var payload = JsonSerializer.Serialize(new
            {
                FilePath = _path,
                Position = consumedPosition,
                CreationTimeUtc = _openCreationUtc,
                FileId = _openFileId,
                FileLength = _stream?.Length ?? 0,
                CommittedAtUtc = DateTimeOffset.UtcNow
            });

            var temp = _checkpointPath + ".tmp";
            File.WriteAllText(temp, payload);
            File.Move(temp, _checkpointPath, overwrite: true);
            _lastError = null;
        }
        catch (Exception ex)
        {
            _lastError =
                "The EVE checkpoint could not be persisted. A restart may replay queued events, which the backend deduplicates.";

            _logger.LogError(
                ex,
                "The EVE checkpoint could not be persisted. Events already queued remain safe; replay is deduplicated by the backend.");
        }
    }

    private void EnsureOpen()
    {
        if (!File.Exists(_path))
        {
            CloseStream();
            return;
        }

        if (_stream == null)
        {
            OpenStream();
            return;
        }

        try
        {
            var info = new FileInfo(_path);

            if (!info.Exists)
            {
                if (_stream.Length <= _position)
                {
                    CloseStream();
                }

                return;
            }

            var currentFileId = GetFileId(_path);

            var identityChanged =
                !string.IsNullOrEmpty(currentFileId) &&
                !string.IsNullOrEmpty(_openFileId)
                    ? !string.Equals(
                        currentFileId,
                        _openFileId,
                        StringComparison.OrdinalIgnoreCase)
                    : info.CreationTimeUtc != _openCreationUtc;

            if (identityChanged)
            {
                if (HasCompleteLineAfterPosition())
                {
                    // The old handle still has unread complete lines after a
                    // rename-based rotation. Finish them before switching.
                    return;
                }

                _logger.LogInformation(
                    "EVE log rotation detected. Opening the new file from the beginning.");

                CloseStream();
                OpenStream(forceStartAtBeginning: true);
                return;
            }

            if (_stream.Length < _position)
            {
                _logger.LogWarning(
                    "EVE log truncation detected (length {Length} is below checkpoint {Position}). Restarting at byte 0.",
                    _stream.Length,
                    _position);

                _position = 0;
                _stream.Seek(0, SeekOrigin.Begin);
                Commit(0);
            }
        }
        catch (IOException ex)
        {
            _lastError = "EVE file identity check failed: " + ex.Message;
            _logger.LogWarning(
                ex,
                "EVE file identity check failed; the existing handle will be reused.");
        }
    }

    private bool HasCompleteLineAfterPosition()
    {
        if (_stream == null)
        {
            return false;
        }

        try
        {
            var length = _stream.Length;

            if (length <= _position)
            {
                return false;
            }

            _stream.Seek(_position, SeekOrigin.Begin);

            var buffer = new byte[BufferSize];
            var remaining = length - _position;

            while (remaining > 0)
            {
                var toRead = (int)Math.Min(buffer.Length, remaining);
                var read = _stream.Read(buffer, 0, toRead);

                if (read <= 0)
                {
                    break;
                }

                if (Array.IndexOf(buffer, (byte)'\n', 0, read) >= 0)
                {
                    return true;
                }

                remaining -= read;
            }
        }
        catch (IOException)
        {
            // Treat an unreadable tail as having no complete line.
        }
        catch (UnauthorizedAccessException)
        {
            // Treat an unreadable tail as having no complete line.
        }

        return false;
    }

    private static string? GetFileId(SafeFileHandle handle)
    {
        if (!OperatingSystem.IsWindows())
        {
            return null;
        }

        if (!GetFileInformationByHandle(handle, out var info))
        {
            return null;
        }

        var index = ((ulong)info.FileIndexHigh << 32) | info.FileIndexLow;

        return $"{info.VolumeSerialNumber:x8}:{index:x16}";
    }

    private static string? GetFileId(string path)
    {
        if (!OperatingSystem.IsWindows())
        {
            return null;
        }

        try
        {
            using var handle = File.OpenHandle(
                path,
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete);

            return GetFileId(handle);
        }
        catch (IOException)
        {
            return null;
        }
        catch (UnauthorizedAccessException)
        {
            return null;
        }
    }

    private void OpenStream(bool forceStartAtBeginning = false)
    {
        try
        {
            _stream = new FileStream(
                _path,
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete,
                BufferSize,
                FileOptions.Asynchronous | FileOptions.SequentialScan);

            _openCreationUtc = File.GetCreationTimeUtc(_path);
            _openFileId = GetFileId(_stream.SafeFileHandle) ?? GetFileId(_path);

            var checkpoint = ReadCheckpoint();

            var checkpointMatchesFile =
                checkpoint != null &&
                string.Equals(
                    checkpoint.FilePath,
                    _path,
                    StringComparison.OrdinalIgnoreCase) &&
                (!string.IsNullOrEmpty(checkpoint.FileId) &&
                 !string.IsNullOrEmpty(_openFileId)
                    ? string.Equals(
                        checkpoint.FileId,
                        _openFileId,
                        StringComparison.OrdinalIgnoreCase)
                    : checkpoint.CreationTimeUtc == _openCreationUtc);

            if (!forceStartAtBeginning &&
                checkpoint != null &&
                checkpoint.Position >= 0 &&
                checkpoint.Position <= _stream.Length &&
                checkpointMatchesFile)
            {
                _position = checkpoint.Position;
                _logger.LogInformation(
                    "Resuming EVE ingestion at byte {Position} for {Path}.",
                    _position,
                    _path);
            }
            else
            {
                _position = forceStartAtBeginning || _startFromBeginning
                    ? 0
                    : _stream.Length;

                _logger.LogInformation(
                    "Starting EVE ingestion at byte {Position} for {Path} (checkpoint {CheckpointState}).",
                    _position,
                    _path,
                    checkpoint == null ? "missing" : "does not match the current file");

                Commit(_position);
            }

            _lastError = null;
        }
        catch (Exception ex)
        {
            _stream?.Dispose();
            _stream = null;
            _lastError =
                "The EVE output file could not be opened: " + ex.Message;
            _logger.LogWarning(
                ex,
                "The EVE output file {Path} could not be opened. It may not exist yet.",
                _path);
        }
    }

    private void CloseStream()
    {
        _stream?.Dispose();
        _stream = null;
    }

    public void Dispose()
    {
        lock (_gate)
        {
            CloseStream();
        }
    }

    private EveCheckpoint? ReadCheckpoint()
    {
        try
        {
            if (!File.Exists(_checkpointPath))
            {
                return null;
            }

            return JsonSerializer.Deserialize<EveCheckpoint>(
                File.ReadAllText(_checkpointPath));
        }
        catch (Exception ex)
        {
            _logger.LogWarning(
                ex,
                "The EVE checkpoint file is unreadable; starting from the configured initial position.");
            return null;
        }
    }

    private sealed class EveCheckpoint
    {
        public string FilePath { get; set; } = string.Empty;

        public long Position { get; set; }

        public DateTime CreationTimeUtc { get; set; }

        public string? FileId { get; set; }

        public long FileLength { get; set; }

        public DateTimeOffset CommittedAtUtc { get; set; }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ByHandleFileInformation
    {
        public uint FileAttributes;
        public uint CreationTimeLow;
        public uint CreationTimeHigh;
        public uint LastAccessTimeLow;
        public uint LastAccessTimeHigh;
        public uint LastWriteTimeLow;
        public uint LastWriteTimeHigh;
        public uint VolumeSerialNumber;
        public uint FileSizeHigh;
        public uint FileSizeLow;
        public uint NumberOfLinks;
        public uint FileIndexHigh;
        public uint FileIndexLow;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandle(
        SafeFileHandle hFile,
        out ByHandleFileInformation lpFileInformation);
}
