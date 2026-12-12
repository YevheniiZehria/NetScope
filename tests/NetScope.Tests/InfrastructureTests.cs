using System.Net;
using System.Text.Json;
using NetScope.Domain;
using NetScope.Infrastructure;

namespace NetScope.Tests;

public class InfrastructureTests
{
    private static readonly OuiLookup Oui = new(Path.Combine(Path.GetTempPath(), "netscope-no-such-oui.gz"), null);

    [Theory]
    [InlineData("00:1B:63:11:22:33", "Apple")]
    [InlineData("3c-22-fb-00-00-01", "Apple")]
    [InlineData("24:0A:C4:12:34:56", "Espressif")]
    public void Oui_resolves_embedded_vendors(string mac, string expected)
    {
        Assert.Contains(expected, Oui.Lookup(mac), StringComparison.OrdinalIgnoreCase);
        Assert.True(Oui.EntryCount > 30_000);
        Assert.Equal("Built-in IEEE registry snapshot", Oui.SourceDescription);
    }

    [Fact]
    public void Oui_flags_locally_administered_macs_as_randomized() =>
        Assert.Equal(OuiLookup.RandomizedVendor, Oui.Lookup("DA:A1:19:00:00:01"));

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("12:3")]
    public void Oui_returns_null_for_invalid(string? mac) => Assert.Null(Oui.Lookup(mac));

    [Fact]
    public void Oui_parses_ieee_csv()
    {
        var csv = "Registry,Assignment,Organization Name,Organization Address\nMA-L,AABBCC,\"Acme, Inc.\",\"Street 1\"\nMA-M,AABBCC1,Other,x\n";
        var t = OuiLookup.ParseCsv(new StringReader(csv));
        Assert.Equal("Acme, Inc.", Assert.Single(t).Value);
    }

    [Fact]
    public void Csv_split_handles_quotes() =>
        Assert.Equal(["a", "b,c", "d\"e", ""], Csv.SplitLine("a,\"b,c\",\"d\"\"e\","));

    [Fact]
    public void Connection_table_lists_sockets_with_processes()
    {
        var table = new IpHelperConnectionTable(new ProcessResolver());
        var list = table.GetConnections();
        Assert.NotEmpty(list);
        Assert.Contains(list, c => c.Protocol == TransportProtocol.Tcp && c.State == TcpState.Listen);
        Assert.All(list, c => Assert.InRange(c.LocalPort, 0, 65535));
        Assert.All(list, c => Assert.False(string.IsNullOrEmpty(c.ProcessName)));
    }

    [Fact]
    public void Connection_table_finds_our_own_listener()
    {
        using var l = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
        l.Start();
        int port = ((IPEndPoint)l.LocalEndpoint).Port;
        var c = Assert.Single(new IpHelperConnectionTable(new ProcessResolver()).GetConnections(),
            x => x.Protocol == TransportProtocol.Tcp && x.LocalPort == port && x.State == TcpState.Listen);
        Assert.Equal(Environment.ProcessId, c.ProcessId);
    }

    [Fact]
    public void Process_resolver_resolves_current_process()
    {
        var (name, path) = new ProcessResolver().Resolve(Environment.ProcessId);
        Assert.False(string.IsNullOrEmpty(name));
        Assert.NotNull(path);
        Assert.Equal("System", new ProcessResolver().Resolve(4).Name);
    }

    [Theory]
    [InlineData("192.168.1.1", true)]
    [InlineData("10.1.2.3", true)]
    [InlineData("172.20.0.1", true)]
    [InlineData("8.8.8.8", false)]
    [InlineData("fe80::1", true)]
    public void Rdap_private_detection(string ip, bool expected) => Assert.Equal(expected, RdapClient.IsPrivate(IPAddress.Parse(ip)));

    [Fact]
    public void Rdap_formats_registration()
    {
        using var doc = JsonDocument.Parse("""
            {"name":"GOGL","handle":"NET-8-8-8-0-2","startAddress":"8.8.8.0","endAddress":"8.8.8.255","country":"US",
             "entities":[{"roles":["registrant"],"vcardArray":["vcard",[["version",{},"text","4.0"],["fn",{},"text","Google LLC"]]]}]}
            """);
        var text = RdapClient.Format(doc.RootElement);
        Assert.Contains("GOGL", text);
        Assert.Contains("8.8.8.0 – 8.8.8.255", text);
        Assert.Contains("Registrant:", text);
        Assert.Contains("Google LLC", text);
    }
}
