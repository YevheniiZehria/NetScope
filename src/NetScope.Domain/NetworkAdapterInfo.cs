namespace NetScope.Domain;

public sealed record NetworkAdapterInfo(
    string Id,
    string Name,
    string Description,
    string MacAddress,
    string Type,
    bool IsUp,
    bool IsWireless,
    long SpeedBitsPerSecond,
    IReadOnlyList<string> IPv4Addresses,
    IReadOnlyList<string> IPv6Addresses,
    IReadOnlyList<int> IPv4PrefixLengths,
    IReadOnlyList<string> Gateways,
    IReadOnlyList<string> DnsServers)
{
    public string IpSummary => string.Join(", ", IPv4Addresses.Concat(IPv6Addresses));
    public string StatusText => IsUp ? "Connected" : "Disconnected";
}
