using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;

namespace NetSentinel.WindowsAgent.Capture;

internal sealed class CaptureProgressState
{
    private long _bytesWritten;
    private long _packetsCaptured;
    private long _packetsDropped;

    public long BytesWritten => Interlocked.Read(ref _bytesWritten);

    public long PacketsCaptured => Interlocked.Read(ref _packetsCaptured);

    public long PacketsDropped => Interlocked.Read(ref _packetsDropped);

    internal void Update(
        long bytes,
        long packets,
        long dropped)
    {
        Interlocked.Exchange(ref _bytesWritten, bytes);
        Interlocked.Exchange(ref _packetsCaptured, packets);
        Interlocked.Exchange(ref _packetsDropped, dropped);
    }
}

public sealed record NpcapCaptureOutcome(
    long BytesWritten,
    long PacketsCaptured,
    long PacketsDropped,
    string StopReason,
    string? Error)
{
    public bool IsSuccess => Error == null;
}

/// <summary>
/// Runs one live capture through Npcap. The caller validates the adapter and
/// supplies a fixed argument set; no shell is involved. The blocking read loop
/// runs on a worker thread with a short pcap read timeout so stop requests and
/// duration/byte limits are honored promptly.
/// </summary>
internal sealed class NpcapCaptureSession
{
    private const uint PcapNetmaskUnknown = 0xFFFFFFFF;
    private const int ProgramSizeBytes = 64;

    private readonly NpcapApi _api;
    private readonly ILogger<NpcapCaptureSession> _logger;

    public NpcapCaptureSession(
        NpcapApi api,
        ILogger<NpcapCaptureSession> logger)
    {
        _api = api;
        _logger = logger;
    }

    public NpcapCaptureOutcome Run(
        string deviceName,
        string outputPath,
        string? filter,
        int snaplen,
        bool promiscuous,
        int readTimeoutMilliseconds,
        long maxBytes,
        int maxDurationSeconds,
        CaptureProgressState progress,
        Func<bool> stopRequested,
        CancellationToken cancellationToken)
    {
        var errorBuffer = new StringBuilder(512);
        var handle = _api.OpenLive(
            deviceName,
            Math.Clamp(snaplen, 65_535, 16 * 1024 * 1024),
            promiscuous,
            Math.Clamp(readTimeoutMilliseconds, 100, 5_000),
            errorBuffer);

        if (handle == IntPtr.Zero)
        {
            return new NpcapCaptureOutcome(
                0,
                0,
                0,
                "error",
                "Npcap could not open the selected adapter: " +
                (errorBuffer.Length > 0
                    ? errorBuffer.ToString()
                    : "unknown pcap_open_live error"));
        }

        var dumper = IntPtr.Zero;
        var program = IntPtr.Zero;

        try
        {
            if (!string.IsNullOrWhiteSpace(filter))
            {
                program = Marshal.AllocHGlobal(ProgramSizeBytes);

                for (var index = 0; index < ProgramSizeBytes; index++)
                {
                    Marshal.WriteByte(program, index, 0);
                }

                if (_api.Compile(
                        handle,
                        program,
                        filter,
                        PcapNetmaskUnknown) != 0)
                {
                    return new NpcapCaptureOutcome(
                        0,
                        0,
                        0,
                        "error",
                        "The capture filter is invalid: " +
                        _api.GetError(handle));
                }

                if (_api.SetFilter(handle, program) != 0)
                {
                    return new NpcapCaptureOutcome(
                        0,
                        0,
                        0,
                        "error",
                        "The capture filter could not be applied: " +
                        _api.GetError(handle));
                }
            }

            dumper = _api.DumpOpen(handle, outputPath);

            if (dumper == IntPtr.Zero)
            {
                return new NpcapCaptureOutcome(
                    0,
                    0,
                    0,
                    "error",
                    "The PCAP output file could not be opened: " +
                    _api.GetError(handle));
            }

            var stopwatch = Stopwatch.StartNew();
            var duration = TimeSpan.FromSeconds(
                Math.Max(1, maxDurationSeconds));

            long bytesWritten = 0;
            long packetsCaptured = 0;
            long packetsDropped = 0;
            var stopReason = "duration";
            string? error = null;
            var lastFlush = stopwatch.Elapsed;

            while (true)
            {
                if (cancellationToken.IsCancellationRequested)
                {
                    stopReason = "agent-shutdown";
                    break;
                }

                if (stopRequested())
                {
                    stopReason = "stop-requested";
                    break;
                }

                if (stopwatch.Elapsed >= duration)
                {
                    stopReason = "duration";
                    break;
                }

                var result = _api.NextPacket(
                    handle,
                    out var headerPointer,
                    out var dataPointer);

                if (result == 1)
                {
                    if (headerPointer == IntPtr.Zero)
                    {
                        continue;
                    }

                    var header = Marshal.PtrToStructure<PcapPacketHeader>(
                        headerPointer);

                    if (bytesWritten + header.CapturedLength > maxBytes)
                    {
                        stopReason = "size";
                        break;
                    }

                    _api.Dump(dumper, ref header, dataPointer);

                    bytesWritten += header.CapturedLength;
                    packetsCaptured++;

                    progress.Update(
                        bytesWritten,
                        packetsCaptured,
                        packetsDropped);

                    continue;
                }

                if (result == 0)
                {
                    // pcap read timeout; loop to re-check limits.
                }
                else if (result == -2)
                {
                    stopReason = "eof";
                    break;
                }
                else
                {
                    stopReason = "error";
                    error =
                        "Packet capture failed: " + _api.GetError(handle);
                    break;
                }

                var now = stopwatch.Elapsed;

                if (now - lastFlush >= TimeSpan.FromSeconds(1))
                {
                    _api.DumpFlush(dumper);

                    var statistics = default(PcapStatistics);

                    if (_api.GetStatistics(handle, ref statistics) == 0)
                    {
                        packetsDropped = statistics.Dropped;
                    }

                    progress.Update(
                        bytesWritten,
                        packetsCaptured,
                        packetsDropped);

                    lastFlush = now;
                }
            }

            _api.DumpFlush(dumper);

            return new NpcapCaptureOutcome(
                bytesWritten,
                packetsCaptured,
                packetsDropped,
                stopReason,
                error);
        }
        finally
        {
            if (dumper != IntPtr.Zero)
            {
                _api.DumpClose(dumper);
            }

            if (program != IntPtr.Zero)
            {
                _api.FreeCode(program);
                Marshal.FreeHGlobal(program);
            }

            _api.Close(handle);
        }
    }
}
