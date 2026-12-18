using System.Runtime.InteropServices;
using System.Text;

namespace NetSentinel.WindowsAgent.Capture;

[StructLayout(LayoutKind.Sequential)]
internal struct PcapTimeval
{
    public int Seconds;

    public int Microseconds;
}

[StructLayout(LayoutKind.Sequential)]
internal struct PcapPacketHeader
{
    public PcapTimeval Timestamp;

    public uint CapturedLength;

    public uint OriginalLength;
}

[StructLayout(LayoutKind.Sequential)]
internal struct PcapStatistics
{
    public uint Received;

    public uint Dropped;

    public uint InterfaceDropped;
}

/// <summary>
/// Direct Npcap <c>wpcap.dll</c> bindings loaded through NativeLibrary. A
/// machine-specific absolute path is not compiled in: the Windows system
/// directory (including the Npcap subdirectory) is resolved at runtime.
/// </summary>
internal sealed class NpcapApi
{
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate IntPtr OpenLiveDelegate(
        [MarshalAs(UnmanagedType.LPStr)] string device,
        int snaplen,
        int promiscuous,
        int readTimeoutMilliseconds,
        StringBuilder errorBuffer);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int CompileDelegate(
        IntPtr handle,
        IntPtr program,
        [MarshalAs(UnmanagedType.LPStr)] string filter,
        int optimize,
        uint netmask);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int SetFilterDelegate(
        IntPtr handle,
        IntPtr program);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate void FreeCodeDelegate(IntPtr program);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate IntPtr DumpOpenDelegate(
        IntPtr handle,
        [MarshalAs(UnmanagedType.LPStr)] string path);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate void DumpDelegate(
        IntPtr user,
        ref PcapPacketHeader header,
        IntPtr data);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int DumpFlushDelegate(IntPtr dumper);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate void DumpCloseDelegate(IntPtr dumper);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int NextPacketDelegate(
        IntPtr handle,
        out IntPtr header,
        out IntPtr data);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int StatisticsDelegate(
        IntPtr handle,
        ref PcapStatistics statistics);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate IntPtr GetErrorDelegate(IntPtr handle);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate void CloseDelegate(IntPtr handle);

    private readonly OpenLiveDelegate _openLive;
    private readonly CompileDelegate _compile;
    private readonly SetFilterDelegate _setFilter;
    private readonly FreeCodeDelegate _freeCode;
    private readonly DumpOpenDelegate _dumpOpen;
    private readonly DumpDelegate _dump;
    private readonly DumpFlushDelegate _dumpFlush;
    private readonly DumpCloseDelegate _dumpClose;
    private readonly NextPacketDelegate _nextPacket;
    private readonly StatisticsDelegate _statistics;
    private readonly GetErrorDelegate _getError;
    private readonly CloseDelegate _close;

    private NpcapApi(IntPtr library)
    {
        _openLive = Get<OpenLiveDelegate>(library, "pcap_open_live");
        _compile = Get<CompileDelegate>(library, "pcap_compile");
        _setFilter = Get<SetFilterDelegate>(library, "pcap_setfilter");
        _freeCode = Get<FreeCodeDelegate>(library, "pcap_freecode");
        _dumpOpen = Get<DumpOpenDelegate>(library, "pcap_dump_open");
        _dump = Get<DumpDelegate>(library, "pcap_dump");
        _dumpFlush = Get<DumpFlushDelegate>(library, "pcap_dump_flush");
        _dumpClose = Get<DumpCloseDelegate>(library, "pcap_dump_close");
        _nextPacket = Get<NextPacketDelegate>(library, "pcap_next_ex");
        _statistics = Get<StatisticsDelegate>(library, "pcap_stats");
        _getError = Get<GetErrorDelegate>(library, "pcap_geterr");
        _close = Get<CloseDelegate>(library, "pcap_close");

        Library = library;
    }

    public IntPtr Library { get; }

    public static bool TryLoad(
        out NpcapApi? api,
        out string? error)
    {
        api = null;
        error = null;

        var systemDirectory = Environment.SystemDirectory;

        var candidates = new[]
        {
            Path.Combine(systemDirectory, "Npcap", "wpcap.dll"),
            Path.Combine(systemDirectory, "wpcap.dll"),
            "wpcap.dll"
        };

        var failures = new List<string>();

        foreach (var candidate in candidates)
        {
            IntPtr handle;

            try
            {
                var loaded = Path.IsPathRooted(candidate)
                    ? NativeLibrary.TryLoad(candidate, out handle)
                    : NativeLibrary.TryLoad(candidate, out handle);

                if (!loaded)
                {
                    failures.Add($"{candidate}: not loaded");
                    continue;
                }
            }
            catch (Exception exception)
            {
                failures.Add($"{candidate}: {exception.Message}");
                continue;
            }

            try
            {
                api = new NpcapApi(handle);
                return true;
            }
            catch (Exception exception)
            {
                failures.Add($"{candidate}: {exception.Message}");

                try
                {
                    NativeLibrary.Free(handle);
                }
                catch
                {
                    // Best effort.
                }
            }
        }

        error =
            "Npcap wpcap.dll could not be loaded. Install Npcap in WinPcap API-compatible mode and verify that the npcap service is running. Tried: " +
            string.Join("; ", failures);

        return false;
    }

    public IntPtr OpenLive(
        string deviceName,
        int snaplen,
        bool promiscuous,
        int readTimeoutMilliseconds,
        StringBuilder errorBuffer) =>
        _openLive(
            deviceName,
            snaplen,
            promiscuous ? 1 : 0,
            readTimeoutMilliseconds,
            errorBuffer);

    public int Compile(
        IntPtr handle,
        IntPtr program,
        string filter,
        uint netmask) =>
        _compile(handle, program, filter, 1, netmask);

    public int SetFilter(IntPtr handle, IntPtr program) =>
        _setFilter(handle, program);

    public void FreeCode(IntPtr program) => _freeCode(program);

    public IntPtr DumpOpen(IntPtr handle, string path) =>
        _dumpOpen(handle, path);

    public void Dump(
        IntPtr dumper,
        ref PcapPacketHeader header,
        IntPtr data) =>
        _dump(dumper, ref header, data);

    public int DumpFlush(IntPtr dumper) => _dumpFlush(dumper);

    public void DumpClose(IntPtr dumper) => _dumpClose(dumper);

    public int NextPacket(
        IntPtr handle,
        out IntPtr header,
        out IntPtr data) =>
        _nextPacket(handle, out header, out data);

    public int GetStatistics(
        IntPtr handle,
        ref PcapStatistics statistics) =>
        _statistics(handle, ref statistics);

    public string GetError(IntPtr handle)
    {
        var pointer = _getError(handle);

        return pointer == IntPtr.Zero
            ? string.Empty
            : Marshal.PtrToStringAnsi(pointer) ?? string.Empty;
    }

    public void Close(IntPtr handle) => _close(handle);

    private static T Get<T>(IntPtr library, string export)
        where T : Delegate
    {
        if (!NativeLibrary.TryGetExport(library, export, out var address))
        {
            throw new InvalidOperationException(
                $"wpcap.dll does not export {export}.");
        }

        return Marshal.GetDelegateForFunctionPointer<T>(address);
    }
}
