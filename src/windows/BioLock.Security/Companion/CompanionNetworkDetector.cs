using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace BioLock.Security.Companion;

public readonly record struct NetworkAddressDiscoveryResult(
    IReadOnlyList<string> Addresses,
    bool HasUsableLanAddress);

/// <summary>
/// Discovers usable local IPv4 addresses for Wi-Fi / LAN pairing while filtering out
/// loopback, tunnel, and virtual host-only adapters unless no physical LAN interface is up.
/// </summary>
public static class CompanionNetworkDetector
{
    private static readonly string[] VirtualAdapterMarkers =
    [
        "vmware",
        "virtualbox",
        "host-only",
        "vethernet",
        "hyper-v",
        "wsl",
        "tap-",
        "tun",
        "zerotier",
        "tailscale",
        "radmin",
        "hamachi",
        "npcap"
    ];

    public static NetworkAddressDiscoveryResult DiscoverLocalIPv4Addresses()
    {
        var preferredWithGateway = new List<(int Score, string Address)>();
        var fallbackPhysical = new List<string>();

        try
        {
            foreach (NetworkInterface nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up ||
                    nic.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel)
                {
                    continue;
                }

                if (IsVirtualAdapter(nic.Name, nic.Description))
                {
                    continue;
                }

                IPInterfaceProperties props = nic.GetIPProperties();
                bool hasIPv4Gateway = props.GatewayAddresses.Any(g =>
                    g.Address.AddressFamily == AddressFamily.InterNetwork &&
                    !IPAddress.IsLoopback(g.Address) &&
                    !g.Address.Equals(IPAddress.Any));

                int nicPriority = nic.NetworkInterfaceType switch
                {
                    NetworkInterfaceType.Wireless80211 => 0,
                    NetworkInterfaceType.Ethernet => 1,
                    _ => 2
                };

                foreach (UnicastIPAddressInformation unicast in props.UnicastAddresses)
                {
                    if (unicast.Address.AddressFamily != AddressFamily.InterNetwork ||
                        IPAddress.IsLoopback(unicast.Address) ||
                        IsLinkLocal(unicast.Address))
                    {
                        continue;
                    }

                    string ipText = unicast.Address.ToString();
                    if (hasIPv4Gateway)
                    {
                        if (!preferredWithGateway.Any(x => string.Equals(x.Address, ipText, StringComparison.Ordinal)))
                        {
                            preferredWithGateway.Add((nicPriority, ipText));
                        }
                    }
                    else if (!fallbackPhysical.Contains(ipText, StringComparer.Ordinal))
                    {
                        fallbackPhysical.Add(ipText);
                    }
                }
            }
        }
        catch (NetworkInformationException)
        {
            // Return loopback fallback below when network enumeration is restricted.
        }

        if (preferredWithGateway.Count > 0)
        {
            List<string> ordered = preferredWithGateway
                .OrderBy(x => x.Score)
                .Select(x => x.Address)
                .ToList();
            return new NetworkAddressDiscoveryResult(ordered, HasUsableLanAddress: true);
        }

        if (fallbackPhysical.Count > 0)
        {
            return new NetworkAddressDiscoveryResult(fallbackPhysical, HasUsableLanAddress: true);
        }

        return new NetworkAddressDiscoveryResult(["127.0.0.1"], HasUsableLanAddress: false);
    }

    public static bool IsVirtualAdapter(string? name, string? description)
    {
        string combined = $"{name} {description}";
        foreach (string marker in VirtualAdapterMarkers)
        {
            if (combined.Contains(marker, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }
        return false;
    }

    private static bool IsLinkLocal(IPAddress address)
    {
        byte[] bytes = address.GetAddressBytes();
        return bytes.Length == 4 && bytes[0] == 169 && bytes[1] == 254;
    }
}
