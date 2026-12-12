using System.Net;
using NetScope.Domain;

namespace NetScope.Application;

public enum TalkerKind { Ip, Mac, Domain, Process }

public enum ProtocolLayer { Network, Transport, Application }

public interface ITrafficAnalytics : IPacketObserver
{
    /// <summary>Raised once per second (worker thread) with the bucket that just closed.</summary>
    event EventHandler<TrafficSnapshot>? SnapshotReady;
    /// <summary>Per-second buckets covering the last <paramref name="window"/> (max 5 minutes), oldest first.</summary>
    IReadOnlyList<TrafficSnapshot> GetSeries(TimeSpan window);
    TrafficSnapshot GetTotals(TimeSpan window);
    IReadOnlyList<ProtocolStat> GetProtocolStats(ProtocolLayer layer);
    IReadOnlyList<TopTalker> GetTopTalkers(TalkerKind kind, int count);
    (long BytesIn, long BytesOut) GetFlowBytes(FlowKey flow);
    /// <summary>Most recent DNS/SNI/HTTP name seen for an address.</summary>
    string? ResolveName(IPAddress address);
    long TotalPackets { get; }
    long TotalBytes { get; }
}

public interface IConnectionMonitor
{
    /// <summary>Current sockets with per-flow byte counts from captured traffic.</summary>
    IReadOnlyList<ConnectionRow> GetConnections();
}

public sealed record ConnectionRow(NetworkConnectionInfo Connection, long BytesSent, long BytesReceived, string? RemoteName)
{
    public bool HasTraffic => BytesSent + BytesReceived > 0;
}

public sealed class SecurityContext
{
    public required AppSettings Settings { get; init; }
    public required ISet<string> LocalIps { get; init; }
    public required ISet<string> GatewayIps { get; init; }
}

public interface ISecurityRule
{
    string Id { get; }
    bool IsEnabled(AppSettings settings);
    IEnumerable<SecurityAlert> Evaluate(PacketRecord packet, SecurityContext context);
    void Reset();
}

public interface ISecurityEngine : IPacketObserver
{
    event EventHandler<SecurityAlert>? AlertRaised;
    IReadOnlyList<SecurityAlert> Alerts { get; }
    void Load(IEnumerable<SecurityAlert> history);
    void Acknowledge(Guid id);
    void Dismiss(Guid id);
    /// <summary>Feeds the "unknown device" rule.</summary>
    void OnNewDevice(DiscoveredDevice device);
}
