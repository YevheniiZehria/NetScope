using System.Net;
using NetScope.Infrastructure;

namespace NetScope.Tests;

public class SubnetCalculatorTests
{
    [Theory]
    [InlineData("192.168.1.37", 24, "192.168.1.0", "192.168.1.255", 254)]
    [InlineData("10.20.30.40", 8, "10.0.0.0", "10.255.255.255", 16777214)]
    [InlineData("172.16.5.9", 20, "172.16.0.0", "172.16.15.255", 4094)]
    [InlineData("192.168.137.1", 31, "192.168.137.0", "192.168.137.1", 2)]
    [InlineData("8.8.8.8", 32, "8.8.8.8", "8.8.8.8", 1)]
    public void Calculates_network_broadcast_and_hosts(string ip, int prefix, string net, string bcast, long hosts)
    {
        var s = SubnetCalculator.Calculate(IPAddress.Parse(ip), prefix);
        Assert.Equal(net, s.Network.ToString());
        Assert.Equal(bcast, s.Broadcast.ToString());
        Assert.Equal(hosts, s.UsableHosts);
        Assert.Equal($"{net}/{prefix}", s.ToString());
    }

    [Fact]
    public void Contains_checks_membership()
    {
        var s = SubnetCalculator.Calculate(IPAddress.Parse("192.168.1.1"), 24);
        Assert.True(s.Contains(IPAddress.Parse("192.168.1.200")));
        Assert.False(s.Contains(IPAddress.Parse("192.168.2.1")));
        Assert.False(s.Contains(IPAddress.IPv6Loopback));
    }

    [Fact]
    public void Rejects_ipv6_and_bad_prefix()
    {
        Assert.Throws<ArgumentException>(() => SubnetCalculator.Calculate(IPAddress.IPv6Loopback, 64));
        Assert.Throws<ArgumentOutOfRangeException>(() => SubnetCalculator.Calculate(IPAddress.Loopback, 33));
    }
}
