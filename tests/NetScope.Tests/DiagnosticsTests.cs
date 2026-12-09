using NetScope.Domain;
using NetScope.Infrastructure;

namespace NetScope.Tests;

/// <summary>Runs against the real machine: verifies the report is complete and every failing check is explained.</summary>
public class DiagnosticsTests
{
    [Fact]
    public async Task Report_contains_all_checks_and_explains_failures()
    {
        var report = await new SystemDiagnostics(new NetworkAdapterService()).RunAsync();

        foreach (var name in new[] { CheckNames.Windows, CheckNames.Admin, CheckNames.Npcap, CheckNames.NpcapService,
                                     CheckNames.Interfaces, CheckNames.Wifi, CheckNames.MonitorMode, CheckNames.Gateway,
                                     CheckNames.LocalAddress, CheckNames.Firewall, CheckNames.Hotspot })
            Assert.Contains(report.Checks, c => c.Name == name);

        foreach (var c in report.Checks.Where(c => c.Status == CheckStatus.Unavailable))
            Assert.False(string.IsNullOrWhiteSpace(c.Why ?? c.Requirement), $"{c.Name} is unavailable without explanation");

        Assert.Contains("compatibility report", report.ToText());
    }

    [Fact]
    public void Adapter_enumeration_returns_formatted_macs()
    {
        var adapters = new NetworkAdapterService().GetAdapters();
        Assert.NotEmpty(adapters);
        Assert.All(adapters.Where(a => a.MacAddress != "—"), a => Assert.Matches("^([0-9A-F]{2}:)+[0-9A-F]{2}$", a.MacAddress));
    }

    [Fact]
    public void Every_visibility_level_has_an_explanation()
    {
        foreach (VisibilityLevel v in Enum.GetValues<VisibilityLevel>())
        {
            Assert.False(string.IsNullOrWhiteSpace(VisibilityInfo.Title(v)));
            Assert.False(string.IsNullOrWhiteSpace(VisibilityInfo.Explanation(v)));
        }
    }
}
