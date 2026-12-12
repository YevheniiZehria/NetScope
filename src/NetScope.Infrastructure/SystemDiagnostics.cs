using System.Diagnostics;
using System.Net;
using System.Security.Principal;
using System.ServiceProcess;
using Microsoft.Win32;
using NetScope.Application;
using NetScope.Domain;

namespace NetScope.Infrastructure;

/// <summary>First-launch / on-demand compatibility check. Every non-OK result explains why, what is needed, the alternative, and what remains invisible.</summary>
public sealed class SystemDiagnostics(INetworkAdapterService adapters) : ISystemDiagnostics
{
    private static readonly string NpcapDir = Path.Combine(Environment.SystemDirectory, "Npcap");

    public CompatibilityReport? LastReport { get; private set; }

    public Task<CompatibilityReport> RunAsync(CancellationToken ct = default) => Task.Run(() =>
    {
        var checks = new List<CompatibilityCheck>();
        var nics = adapters.GetAdapters();

        checks.Add(CheckWindows());
        checks.Add(CheckAdmin());
        var npcap = CheckNpcap();
        checks.Add(npcap);
        checks.Add(CheckNpcapService());
        checks.Add(CheckWinPcapCompat());
        checks.Add(CheckInterfaces(nics));
        var wifi = nics.Where(n => n.IsWireless).ToList();
        checks.Add(CheckWifi(wifi));
        ct.ThrowIfCancellationRequested();
        checks.Add(CheckMonitorMode(wifi, npcap.Status == CheckStatus.Ok, ct));
        checks.AddRange(CheckAddressing(nics));
        checks.Add(CheckFirewall());
        checks.Add(CheckHotspot(nics));

        return LastReport = new CompatibilityReport(DateTimeOffset.Now, checks);
    }, ct);

    private static CompatibilityCheck CheckWindows()
    {
        var v = Environment.OSVersion.Version;
        string product = Registry.GetValue(@"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion", "ProductName", null) as string ?? "Windows";
        string display = Registry.GetValue(@"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion", "DisplayVersion", null) as string ?? "";
        if (v.Build >= 22000 && product.Contains("Windows 10")) product = product.Replace("Windows 10", "Windows 11");
        bool ok = v.Major >= 10;
        return new(CheckNames.Windows, ok ? CheckStatus.Ok : CheckStatus.Unavailable,
            $"{product} {display} (build {v.Build})".Trim(),
            Why: ok ? null : "NetScope requires Windows 10 or newer.",
            Requirement: ok ? null : "Windows 10/11 x64.");
    }

    public static bool IsAdministrator()
    {
        using var id = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
    }

    private static CompatibilityCheck CheckAdmin()
    {
        bool admin = IsAdministrator();
        bool adminOnly = ReadNpcapParam("AdminOnly") == 1;
        if (admin) return new(CheckNames.Admin, CheckStatus.Ok, "Running as administrator.");
        return adminOnly
            ? new(CheckNames.Admin, CheckStatus.Unavailable, "Not running as administrator, and Npcap is restricted to administrators.",
                Why: "Npcap was installed with 'Restrict driver access to Administrators only'.",
                Requirement: "Restart NetScope with 'Run as administrator'.",
                Alternative: "Open saved PCAP files (no capture rights needed).",
                Inaccessible: "Live packet capture.")
            : new(CheckNames.Admin, CheckStatus.Warning, "Not running as administrator.",
                Why: "Npcap allows non-admin capture, but some features (ICMP discovery, service queries) may be limited.",
                Requirement: "Run as administrator for full functionality.");
    }

    private static CompatibilityCheck CheckNpcap()
    {
        string dll = Path.Combine(NpcapDir, "wpcap.dll");
        if (!File.Exists(dll))
            return new(CheckNames.Npcap, CheckStatus.Unavailable, "Npcap is not installed.",
                Why: "Windows has no built-in raw packet capture API for applications.",
                Requirement: "Install Npcap from https://npcap.com (enable 'WinPcap API-compatible mode').",
                Alternative: "Open existing PCAP/PCAPNG files; device list from the Windows ARP table.",
                Inaccessible: "All live packets.");
        // wpcap.dll's file version is the bundled libpcap version, not Npcap's; the uninstall key has the real one.
        string ver = Registry.GetValue(@"HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\NpcapInst", "DisplayVersion", null) as string
                     ?? Registry.GetValue(@"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\NpcapInst", "DisplayVersion", null) as string
                     ?? "unknown version";
        return new(CheckNames.Npcap, CheckStatus.Ok, $"Npcap {ver} installed.");
    }

    private static CompatibilityCheck CheckNpcapService()
    {
        try
        {
            using var sc = new ServiceController("npcap");
            return sc.Status == ServiceControllerStatus.Running
                ? new(CheckNames.NpcapService, CheckStatus.Ok, "Npcap driver service is running.")
                : new(CheckNames.NpcapService, CheckStatus.Unavailable, $"Npcap service is {sc.Status}.",
                    Why: "The capture driver must be running to open adapters.",
                    Requirement: "Run 'sc start npcap' as administrator, or reinstall Npcap.",
                    Inaccessible: "All live packets.");
        }
        catch (InvalidOperationException)
        {
            return new(CheckNames.NpcapService, CheckStatus.Unavailable, "Npcap service not found.",
                Requirement: "Install Npcap from https://npcap.com.");
        }
    }

    private static CompatibilityCheck CheckWinPcapCompat()
    {
        bool present = File.Exists(Path.Combine(Environment.SystemDirectory, "wpcap.dll"));
        return present
            ? new(CheckNames.WinPcapCompat, CheckStatus.Ok, "wpcap.dll available in System32.")
            : new(CheckNames.WinPcapCompat, CheckStatus.Warning, "WinPcap-compatible mode is not enabled.",
                Why: "SharpPcap loads wpcap.dll; NetScope adds the Npcap folder to its DLL search path as a fallback.",
                Requirement: "Reinstall Npcap with 'WinPcap API-compatible mode' if capture fails to start.");
    }

    private static CompatibilityCheck CheckInterfaces(IReadOnlyList<NetworkAdapterInfo> nics)
    {
        int up = nics.Count(n => n.IsUp);
        return up > 0
            ? new(CheckNames.Interfaces, CheckStatus.Ok, $"{nics.Count} adapters found, {up} connected.")
            : new(CheckNames.Interfaces, CheckStatus.Unavailable, "No connected network adapter.",
                Requirement: "Connect to your Wi-Fi or Ethernet network.");
    }

    private static CompatibilityCheck CheckWifi(List<NetworkAdapterInfo> wifi)
    {
        if (wifi.Count == 0)
            return new(CheckNames.Wifi, CheckStatus.Warning, "No Wi-Fi adapter detected.",
                Why: "Wireless analysis and monitor mode need a Wi-Fi adapter.",
                Alternative: "Wired capture, router capture or PCAP import still work.",
                Inaccessible: "802.11 frames, nearby access points, signal strength.");
        var connected = wifi.FirstOrDefault(w => w.IsUp);
        return new(CheckNames.Wifi, CheckStatus.Ok,
            connected is null ? $"{wifi.Count} Wi-Fi adapter(s), none connected: {wifi[0].Description}"
                              : $"{connected.Description} — connected.");
    }

    private static CompatibilityCheck CheckMonitorMode(List<NetworkAdapterInfo> wifi, bool npcapOk, CancellationToken ct)
    {
        const string inaccessible = "Other devices' Wi-Fi frames; data inside WPA2/WPA3 frames stays encrypted even in monitor mode.";
        if (wifi.Count == 0 || !npcapOk)
            return new(CheckNames.MonitorMode, CheckStatus.Unavailable, "Cannot test: no Wi-Fi adapter or Npcap missing.", Inaccessible: inaccessible);

        if (ReadNpcapParam("Dot11Support") != 1)
            return new(CheckNames.MonitorMode, CheckStatus.Unavailable, "Npcap raw 802.11 support is disabled.",
                Why: "Npcap was installed without 'Support raw 802.11 traffic (and monitor mode) for wireless adapters'.",
                Requirement: "Reinstall Npcap with raw 802.11 support, plus an adapter whose driver supports Native Wi-Fi monitor mode.",
                Alternative: "Router capture (SSH/tcpdump), port mirroring, or Windows Mobile Hotspot monitoring.",
                Inaccessible: inaccessible);

        string helper = Path.Combine(NpcapDir, "WlanHelper.exe");
        if (!File.Exists(helper))
            return new(CheckNames.MonitorMode, CheckStatus.Warning, "WlanHelper.exe not found; monitor-mode support undetermined.", Inaccessible: inaccessible);

        var results = new List<string>();
        bool any = false;
        foreach (var w in wifi)
        {
            ct.ThrowIfCancellationRequested();
            string output = RunTool(helper, $"{w.Id.Trim('{', '}')} modes", TimeSpan.FromSeconds(5));
            bool monitor = output.Contains("monitor", StringComparison.OrdinalIgnoreCase);
            any |= monitor;
            results.Add($"{w.Description}: {(monitor ? "monitor mode supported" : "monitor mode not reported by driver")}");
        }
        return new(CheckNames.MonitorMode, any ? CheckStatus.Ok : CheckStatus.Unavailable, string.Join("; ", results),
            Why: any ? null : "The Wi-Fi driver does not expose Native Wi-Fi monitor mode (most built-in laptop adapters don't).",
            Requirement: any ? null : "A USB Wi-Fi adapter whose Windows driver supports monitor mode.",
            Alternative: any ? null : "Router capture, port mirroring or Mobile Hotspot.",
            Inaccessible: inaccessible);
    }

    private static IEnumerable<CompatibilityCheck> CheckAddressing(IReadOnlyList<NetworkAdapterInfo> nics)
    {
        var primary = nics.FirstOrDefault(n => n.IsUp && n.Gateways.Count > 0);
        if (primary is null)
        {
            yield return new(CheckNames.Gateway, CheckStatus.Unavailable, "No default gateway found.",
                Why: "You may be offline or on an isolated network.", Requirement: "Connect to your router.");
            yield return new(CheckNames.LocalAddress, CheckStatus.Warning, "No routable local address.");
            yield break;
        }
        yield return new(CheckNames.Gateway, CheckStatus.Ok, $"{string.Join(", ", primary.Gateways)} via {primary.Name}");

        if (primary.IPv4Addresses.Count > 0 && IPAddress.TryParse(primary.IPv4Addresses[0], out var ip))
        {
            var subnet = SubnetCalculator.Calculate(ip, primary.IPv4PrefixLengths[0]);
            yield return new(CheckNames.LocalAddress, CheckStatus.Ok, $"{ip} on subnet {subnet} ({subnet.UsableHosts} possible hosts)");
        }
        else
        {
            yield return new(CheckNames.LocalAddress, CheckStatus.Warning, "Only IPv6 addresses on the primary adapter.");
        }
    }

    private static CompatibilityCheck CheckFirewall()
    {
        const string root = @"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\";
        var enabled = new[] { "DomainProfile", "StandardProfile", "PublicProfile" }
            .Where(p => Registry.GetValue(root + p, "EnableFirewall", 0) is int v && v == 1)
            .Select(p => p == "StandardProfile" ? "Private" : p.Replace("Profile", ""))
            .ToList();
        return new(CheckNames.Firewall, CheckStatus.Ok,
            enabled.Count == 0 ? "Disabled on all profiles." : $"Enabled on: {string.Join(", ", enabled)}.",
            Why: "The firewall does not affect passive capture. Other devices' own firewalls may ignore ping, so ICMP discovery can miss devices.");
    }

    private static CompatibilityCheck CheckHotspot(IReadOnlyList<NetworkAdapterInfo> nics)
    {
        // Windows Mobile Hotspot uses a Wi-Fi Direct virtual adapter, usually 192.168.137.1.
        var hs = nics.FirstOrDefault(n => n.IsUp && (n.Description.Contains("Wi-Fi Direct Virtual", StringComparison.OrdinalIgnoreCase)
                                                   || n.IPv4Addresses.Contains("192.168.137.1")));
        return hs is not null
            ? new(CheckNames.Hotspot, CheckStatus.Ok, $"Hotspot appears active on '{hs.Name}' ({hs.IpSummary}).")
            : new(CheckNames.Hotspot, CheckStatus.Warning, "Mobile Hotspot is not active.",
                Why: "When this PC shares its connection, traffic of devices joined to it passes through this PC and can be captured per device.",
                Requirement: "Settings → Network & internet → Mobile hotspot.",
                Inaccessible: "Without it, other devices' unicast traffic on your Wi-Fi is not visible from this PC.");
    }

    private static int? ReadNpcapParam(string name) =>
        Registry.GetValue(@"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\npcap\Parameters", name, null) as int?;

    private static string RunTool(string exe, string args, TimeSpan timeout)
    {
        try
        {
            using var p = Process.Start(new ProcessStartInfo(exe, args)
            {
                RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true,
            });
            if (p is null) return "";
            var stdout = p.StandardOutput.ReadToEndAsync();
            if (!p.WaitForExit(timeout)) { try { p.Kill(); } catch { } return ""; }
            return stdout.Result;
        }
        catch (Exception) { return ""; }
    }
}
