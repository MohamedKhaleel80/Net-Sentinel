using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace NetSentinel.API.Services.Firewall;

public sealed record FirewallTarget(
    string Canonical,
    string Address,
    int? Prefix,
    AddressFamily AddressFamily)
{
    public bool IsPrefix => Prefix.HasValue;

    public string FirewallValue => Canonical;

    public string RuleName
    {
        get
        {
            var hash = SHA256.HashData(
                Encoding.UTF8.GetBytes(Canonical));
            return $"NetSentinel-Block-{Convert.ToHexString(hash)[..16].ToLowerInvariant()}";
        }
    }

    public static bool TryNormalize(
        string? input,
        out FirewallTarget? target,
        out string error)
    {
        target = null;
        error = string.Empty;

        if (string.IsNullOrWhiteSpace(input))
        {
            error = "An IP address or CIDR prefix is required.";
            return false;
        }

        var value = input.Trim();
        var slashIndex = value.IndexOf('/');
        var addressText = slashIndex >= 0
            ? value[..slashIndex]
            : value;
        var prefixText = slashIndex >= 0
            ? value[(slashIndex + 1)..]
            : null;

        if (slashIndex >= 0 &&
            (slashIndex != value.LastIndexOf('/') ||
             string.IsNullOrWhiteSpace(prefixText)))
        {
            error = "The CIDR prefix is malformed.";
            return false;
        }

        if (!IPAddress.TryParse(addressText, out var address))
        {
            error = "Enter a valid IPv4 or IPv6 address or CIDR prefix.";
            return false;
        }

        if (address.AddressFamily == AddressFamily.InterNetworkV6 &&
            address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        if (address.AddressFamily != AddressFamily.InterNetwork &&
            address.AddressFamily != AddressFamily.InterNetworkV6)
        {
            error = "Only IPv4 and IPv6 targets are supported.";
            return false;
        }

        if (address.AddressFamily == AddressFamily.InterNetworkV6 &&
            address.ScopeId != 0)
        {
            error = "IPv6 scope identifiers are not supported in firewall rules.";
            return false;
        }

        if (address.Equals(IPAddress.Any) ||
            address.Equals(IPAddress.IPv6Any) ||
            address.Equals(IPAddress.Broadcast))
        {
            error = "Wildcard and broadcast addresses cannot be blocked as a target.";
            return false;
        }

        var maxPrefix = address.AddressFamily == AddressFamily.InterNetwork
            ? 32
            : 128;

        int? prefix = null;
        if (prefixText != null)
        {
            if (!int.TryParse(prefixText, out var parsedPrefix) ||
                parsedPrefix < 1 ||
                parsedPrefix > maxPrefix)
            {
                error = $"The CIDR prefix must be between 1 and {maxPrefix}.";
                return false;
            }

            prefix = parsedPrefix;
        }

        var addressBytes = address.GetAddressBytes();
        if (prefix.HasValue && prefix.Value < maxPrefix)
        {
            var fullBytes = prefix.Value / 8;
            var remainingBits = prefix.Value % 8;

            for (var i = fullBytes; i < addressBytes.Length; i++)
            {
                addressBytes[i] = i == fullBytes && remainingBits > 0
                    ? (byte)(addressBytes[i] & (0xFF << (8 - remainingBits)))
                    : (byte)0;
            }
        }

        var normalizedAddress = new IPAddress(addressBytes);
        var canonical = prefix.HasValue
            ? $"{normalizedAddress}/{prefix.Value}"
            : normalizedAddress.ToString();

        target = new FirewallTarget(
            Canonical: canonical,
            Address: normalizedAddress.ToString(),
            Prefix: prefix,
            AddressFamily: address.AddressFamily);

        return true;
    }

    public bool OutputContainsTarget(string output) =>
        output.Contains(Address, StringComparison.OrdinalIgnoreCase) &&
        (!IsPrefix ||
         output.Contains(Canonical, StringComparison.OrdinalIgnoreCase) ||
         output.Contains(Address, StringComparison.OrdinalIgnoreCase));
}
