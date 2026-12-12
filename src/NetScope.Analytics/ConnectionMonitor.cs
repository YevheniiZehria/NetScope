using NetScope.Application;

namespace NetScope.Analytics;

/// <summary>Socket table rows joined with per-flow byte counts and DNS/SNI names from captured traffic.</summary>
public sealed class ConnectionMonitor(IConnectionTable table, ITrafficAnalytics analytics) : IConnectionMonitor
{
    public IReadOnlyList<ConnectionRow> GetConnections() =>
        table.GetConnections().Select(c =>
        {
            var (bytesIn, bytesOut) = c.Flow is { } f ? analytics.GetFlowBytes(f) : (0, 0);
            return new ConnectionRow(c, bytesOut, bytesIn, c.RemoteAddress is null ? null : analytics.ResolveName(c.RemoteAddress));
        }).ToList();
}
