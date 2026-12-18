using System.Net;
using System.Net.NetworkInformation;
using System.Text.Json;
using Microsoft.Win32;
using NetSentinel.WindowsAgent.Configuration;

namespace NetSentinel.WindowsAgent.Network;

public sealed record NetworkInterfaceSnapshot(
    string Id,
    string Name,
    string? Description,
    string? MacAddress,
    string InterfaceType,
    string Status,
    long? SpeedBitsPerSecond,
    IReadOnlyList<string> IPv4Addresses,
    IReadOnlyList<string> IPv6Addresses,
    bool IsUp,
    bool SupportsCapture)
{
    /// <summary>
    /// Npcap device name consumed by Suricata's -i argument.
    /// </summary>
    public string NpcapDeviceName =>
        Id.StartsWith(@"\Device\NPF_", StringComparison.OrdinalIgnoreCase)
            ? Id
            : @"\Device\NPF_" + Id;
}

public sealed record NpcapStatus(
    bool ServiceRegistered,
    bool DriverFilePresent,
    bool CaptureLibraryPresent,
    string Summary)
{
    public bool IsAvailable =>
        ServiceRegistered && CaptureLibraryPresent;
}

/// <summary>
/// Enumerates Windows adapters and maps their GUIDs to the Npcap device name
/// Suricata expects. Selection is persisted and always revalidated against a
/// fresh enumeration; an identifier supplied by the backend is never passed
/// to a process unless it matches a reported, currently-up interface.
/// </summary>
public sealed class NetworkInterfaceManager
{
    /// <summary>
    /// Adapter names and descriptions that identify filter drivers, virtual
    /// switches, or pseudo-interfaces. These entries may be enumerated by
    /// Windows after Npcap is installed, but they are never valid Suricata
    /// capture sources even when the OS reports them as "up".
    /// </summary>
    private static readonly string[] VirtualOrFilterMarkers =
    {
        "vmware",
        "virtual",
        "hyper-v",
        "loopback",
        "wan miniport",
        "npcap",
        "qos packet scheduler",
        "packet scheduler",
        "wfp",
        "filter driver",
        "native wifi",
        "native wi-fi",
        "tap-",
        "vpn",
        "bluetooth",
        "kernel debug",
        "teredo",
        "6to4",
        "ip-https",
        "wi-fi direct",
        "pseudo"
    };

    private readonly AgentOptions _options;
    private readonly ILogger<NetworkInterfaceManager> _logger;
    private readonly string _selectionFile;
    private readonly object _gate = new();

    private IReadOnlyList<NetworkInterfaceSnapshot> _cached =
        Array.Empty<NetworkInterfaceSnapshot>();

    private DateTimeOffset _cachedAt = DateTimeOffset.MinValue;

    public NetworkInterfaceManager(
        IOptions<AgentOptions> options,
        ILogger<NetworkInterfaceManager> logger)
    {
        _options = options.Value;
        _logger = logger;

        var stateDirectory = PathResolver.EnsureDirectory(
            AgentPathResolver.ResolveAgainstDataRoot(
                _options,
                _options.StateDirectory,
                "Agent:StateDirectory"));

        _selectionFile = Path.Combine(
            stateDirectory,
            "interface-selection.json");
    }

    public NpcapStatus DetectNpcap()
    {
        var serviceRegistered = false;
        var driverFilePresent = false;
        var libraryPresent = false;

        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(
                @"SYSTEM\CurrentControlSet\Services\npcap");

            serviceRegistered = key != null;
        }
        catch (Exception ex)
        {
            _logger.LogDebug(
                ex,
                "Npcap service registry key could not be read.");
        }

        var system = Environment.GetFolderPath(
            Environment.SpecialFolder.System);

        driverFilePresent = File.Exists(
            Path.Combine(system, "drivers", "npcap.sys"));

        libraryPresent =
            File.Exists(Path.Combine(system, "Npcap", "wpcap.dll")) ||
            File.Exists(Path.Combine(system, "wpcap.dll"));

        var summary = serviceRegistered && libraryPresent
            ? "Npcap service and capture library are present. Live capture still depends on adapter permissions and traffic."
            : !serviceRegistered
                ? "The Npcap service is not registered. Install Npcap before starting Suricata."
                : "The Npcap service is registered, but wpcap.dll was not found in the expected System32 locations.";

        return new NpcapStatus(
            serviceRegistered,
            driverFilePresent,
            libraryPresent,
            summary);
    }

    public IReadOnlyList<NetworkInterfaceSnapshot> GetInterfaces(
        bool forceRefresh = false)
    {
        lock (_gate)
        {
            if (!forceRefresh &&
                _cached.Count > 0 &&
                DateTimeOffset.UtcNow - _cachedAt <
                TimeSpan.FromSeconds(
                    Math.Max(5, _options.InterfaceRefreshSeconds)))
            {
                return _cached;
            }

            _cached = Enumerate();
            _cachedAt = DateTimeOffset.UtcNow;
            return _cached;
        }
    }

    public NetworkInterfaceSnapshot? SelectInterface(
        string? preferredId = null)
    {
        var interfaces = GetInterfaces(forceRefresh: true);

        var candidates = new[]
        {
            preferredId,
            _options.PreferredInterfaceId,
            ReadPersistedSelection()
        };

        foreach (var candidate in candidates)
        {
            if (string.IsNullOrWhiteSpace(candidate))
            {
                continue;
            }

            var match = interfaces.FirstOrDefault(x =>
                string.Equals(
                    x.Id,
                    candidate,
                    StringComparison.OrdinalIgnoreCase) ||
                string.Equals(
                    x.NpcapDeviceName,
                    candidate,
                    StringComparison.OrdinalIgnoreCase));

            if (match != null && match.IsUp && match.SupportsCapture)
            {
                PersistSelection(match);
                return match;
            }

            _logger.LogWarning(
                "Configured capture interface {InterfaceId} is no longer present, is down, or is not a real capture adapter; falling back to automatic selection.",
                candidate);
        }

        var automatic =
            interfaces
                .Where(x => x.IsUp && x.SupportsCapture)
                .OrderBy(x => IsVirtualOrFilter(x.Description) ? 1 : 0)
                .ThenBy(x => InterfacePreference(x.InterfaceType))
                .FirstOrDefault();

        if (automatic == null)
        {
            _logger.LogError(
                "No up capture-capable network interface was found. Npcap status: {NpcapStatus}",
                DetectNpcap().Summary);
            return null;
        }

        PersistSelection(automatic);

        _logger.LogInformation(
            "Selected capture interface {Name} ({Id}) automatically. Confirm it is the intended monitoring interface.",
            automatic.Name,
            automatic.NpcapDeviceName);

        return automatic;
    }

    public NetworkInterfaceSnapshot? FindById(string? id)
    {
        if (string.IsNullOrWhiteSpace(id))
        {
            return null;
        }

        return GetInterfaces()
            .FirstOrDefault(x =>
                string.Equals(
                    x.Id,
                    id,
                    StringComparison.OrdinalIgnoreCase) ||
                string.Equals(
                    x.NpcapDeviceName,
                    id,
                    StringComparison.OrdinalIgnoreCase));
    }

    public void PersistSelection(NetworkInterfaceSnapshot snapshot)
    {
        try
        {
            var payload = JsonSerializer.Serialize(
                new
                {
                    snapshot.Id,
                    snapshot.Name,
                    SelectedAtUtc = DateTimeOffset.UtcNow
                });

            var temp = _selectionFile + ".tmp";
            File.WriteAllText(temp, payload);
            File.Move(temp, _selectionFile, overwrite: true);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(
                ex,
                "The selected capture interface could not be persisted.");
        }
    }

    private string? ReadPersistedSelection()
    {
        try
        {
            if (!File.Exists(_selectionFile))
            {
                return null;
            }

            using var document = JsonDocument.Parse(
                File.ReadAllText(_selectionFile));

            return document.RootElement.TryGetProperty(
                "Id",
                out var id)
                ? id.GetString()
                : null;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(
                ex,
                "The persisted interface selection could not be read.");
            return null;
        }
    }

    private static IReadOnlyList<NetworkInterfaceSnapshot> Enumerate()
    {
        var results = new List<NetworkInterfaceSnapshot>();

        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            try
            {
                var properties = nic.GetIPProperties();

                var ipv4 = properties.UnicastAddresses
                    .Where(x => x.Address.AddressFamily ==
                                System.Net.Sockets.AddressFamily.InterNetwork)
                    .Select(x => x.Address.ToString())
                    .Distinct()
                    .ToList();

                var ipv6 = properties.UnicastAddresses
                    .Where(x => x.Address.AddressFamily ==
                                System.Net.Sockets.AddressFamily.InterNetworkV6)
                    .Select(x => x.Address.ToString())
                    .Distinct()
                    .ToList();

                long? speed = null;

                try
                {
                    speed = nic.Speed > 0
                        ? nic.Speed
                        : null;
                }
                catch (NetworkInformationException)
                {
                    // Some virtual adapters do not expose a speed.
                }

                var isUp =
                    nic.OperationalStatus == OperationalStatus.Up;

                var macAddress = FormatMac(nic.GetPhysicalAddress());

                var supportsCapture = IsCaptureCapable(
                    nic.Name,
                    nic.Description,
                    nic.NetworkInterfaceType,
                    isUp,
                    macAddress);

                results.Add(new NetworkInterfaceSnapshot(
                    nic.Id,
                    nic.Name,
                    nic.Description,
                    macAddress,
                    nic.NetworkInterfaceType.ToString(),
                    nic.OperationalStatus.ToString(),
                    speed,
                    ipv4,
                    ipv6,
                    isUp,
                    supportsCapture));
            }
            catch (Exception)
            {
                // An adapter can disappear mid-enumeration. Skip it; the next
                // refresh will pick up the current set.
            }
        }

        return results
            .OrderByDescending(x => x.IsUp)
            .ThenBy(x => x.Name)
            .ToList();
    }

    /// <summary>
    /// Single authoritative gate for advertising or selecting a capture
    /// source. Adapters must be up, real (not loopback/tunnel), carry a
    /// hardware address, and must not be an Npcap/QoS/WFP/virtual
    /// pseudo-interface. Pseudo-interfaces remain listed with their truthful
    /// state, but they are never reported as capture-capable, because Suricata
    /// cannot capture on a filter driver entry.
    /// </summary>
    public static bool IsCaptureCapable(
        string? name,
        string? description,
        NetworkInterfaceType type,
        bool isUp,
        string? macAddress)
    {
        if (!isUp)
        {
            return false;
        }

        if (type is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel)
        {
            return false;
        }

        if (string.IsNullOrWhiteSpace(macAddress))
        {
            return false;
        }

        return !IsVirtualOrFilter(name) && !IsVirtualOrFilter(description);
    }

    private static string? FormatMac(PhysicalAddress address)
    {
        var bytes = address.GetAddressBytes();

        return bytes.Length == 0
            ? null
            : string.Join(
                ":",
                bytes.Select(x => x.ToString("X2")));
    }

    private static bool IsVirtualOrFilter(string? value) =>
        !string.IsNullOrWhiteSpace(value) &&
        VirtualOrFilterMarkers.Any(marker =>
            value.Contains(
                marker,
                StringComparison.OrdinalIgnoreCase));

    private static int InterfacePreference(string type) =>
        type switch
        {
            "Ethernet" => 0,
            "Wireless80211" => 1,
            "GigabitEthernet" => 2,
            _ => 5
        };
}
