using System.Net;
using NetScope.DeviceDiscovery;
using NetScope.Domain;
using NetScope.Infrastructure;

namespace NetScope.Tests;

public class DeviceDiscoveryTests
{
    private static NetworkAdapterInfo Adapter() => new(
        "id", "Ethernet", "Test NIC", "AA:BB:CC:DD:EE:FF", "Ethernet", true, false, 1_000_000_000,
        ["192.168.1.10"], [], [24], ["192.168.1.1"], ["192.168.1.1"]);

    [Fact]
    public void FormatMac_FormatsBytes() =>
        Assert.Equal("00:1A:2B:3C:4D:5E", DeviceClassifier.FormatMac([0x00, 0x1A, 0x2B, 0x3C, 0x4D, 0x5E, 0, 0], 6));

    [Theory]
    [InlineData(new byte[] { 0, 0, 0, 0, 0, 0 }, 6)]
    [InlineData(new byte[] { 1, 2, 3 }, 0)]
    public void FormatMac_ReturnsNullForEmptyOrZero(byte[] bytes, int len) => Assert.Null(DeviceClassifier.FormatMac(bytes, len));

    [Theory]
    [InlineData("aa-bb-cc-dd-ee-ff")]
    [InlineData("AA:BB:CC:DD:EE:FF")]
    [InlineData("aabb.ccdd.eeff")]
    [InlineData("AABBCCDDEEFF")]
    public void NormalizeMac_AcceptsCommonFormats(string input) =>
        Assert.Equal("AA:BB:CC:DD:EE:FF", DeviceClassifier.NormalizeMac(input));

    [Theory]
    [InlineData(null)]
    [InlineData("—")]
    [InlineData("AA:BB:CC")]
    [InlineData("GG:BB:CC:DD:EE:FF")]
    public void NormalizeMac_RejectsInvalid(string? input) => Assert.Null(DeviceClassifier.NormalizeMac(input));

    [Theory]
    [InlineData("192.168.1.1", DeviceType.Gateway)]
    [InlineData("192.168.1.10", DeviceType.LocalHost)]
    [InlineData("192.168.1.50", DeviceType.Endpoint)]
    public void Classify_IdentifiesGatewayAndLocalHost(string ip, DeviceType expected) =>
        Assert.Equal(expected, DeviceClassifier.Classify(ip, Adapter()));

    private static readonly DiscoveredDevice Phone = new()
    {
        IpAddress = "192.168.1.23", MacAddress = "11:22:33:44:55:66", Hostname = "pixel-phone.lan", IsOnline = true,
    };

    [Theory]
    [InlineData("")]
    [InlineData(null)]
    [InlineData("PIXEL")]
    [InlineData("1.23")]
    [InlineData("33:44")]
    [InlineData("endpoint")]
    public void Filter_Matches(string? text) => Assert.True(DeviceFilter.Matches(Phone, text));

    [Fact]
    public void Filter_NoMatch() => Assert.False(DeviceFilter.Matches(Phone, "printer"));

    [Fact]
    public void Sort_GatewayThenLocalThenNumericIp()
    {
        var list = new[]
        {
            new DiscoveredDevice { IpAddress = "192.168.1.100" },
            new DiscoveredDevice { IpAddress = "192.168.1.9" },
            new DiscoveredDevice { IpAddress = "192.168.1.10", DeviceType = DeviceType.LocalHost },
            new DiscoveredDevice { IpAddress = "192.168.1.1", DeviceType = DeviceType.Gateway },
        };
        Assert.Equal(["192.168.1.1", "192.168.1.10", "192.168.1.9", "192.168.1.100"], DeviceFilter.Sort(list).Select(d => d.IpAddress));
    }

    [Theory]
    [InlineData(30, 2)]
    [InlineData(24, 254)]
    [InlineData(32, 1)]
    public void EnumerateHosts_ReturnsUsableHosts(int prefix, int count)
    {
        var hosts = SubnetCalculator.Calculate(IPAddress.Parse("10.0.0.5"), prefix).EnumerateHosts().ToList();
        Assert.Equal(count, hosts.Count);
    }
}
