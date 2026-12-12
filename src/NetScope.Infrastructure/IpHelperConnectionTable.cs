using System.Net;
using System.Runtime.InteropServices;
using NetScope.Application;
using NetScope.Domain;
using NetScope.Infrastructure.Interop;

namespace NetScope.Infrastructure;

/// <summary>netstat-style socket list via GetExtendedTcpTable / GetExtendedUdpTable (works without administrator rights).</summary>
public sealed class IpHelperConnectionTable(IProcessResolver processes) : IConnectionTable
{
    public IReadOnlyList<NetworkConnectionInfo> GetConnections()
    {
        var list = new List<NetworkConnectionInfo>(256);
        ReadTcp4(list);
        ReadTcp6(list);
        ReadUdp4(list);
        ReadUdp6(list);
        return list;
    }

    public bool TryClose(NetworkConnectionInfo c, out string? error)
    {
        error = null;
        if (c.Protocol != TransportProtocol.Tcp || c.LocalAddress.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork || c.RemoteAddress is null)
        {
            error = "Only IPv4 TCP connections can be closed.";
            return false;
        }
        var row = new IpHelper.MibTcpRow
        {
            State = IpHelper.MibTcpStateDeleteTcb,
            LocalAddr = ToRaw(c.LocalAddress),
            LocalPort = PortToRaw(c.LocalPort),
            RemoteAddr = ToRaw(c.RemoteAddress),
            RemotePort = PortToRaw(c.RemotePort),
        };
        int rc = IpHelper.SetTcpEntry(ref row);
        if (rc == 0) return true;
        error = rc == 5 ? "Access denied: closing connections requires administrator rights." : $"SetTcpEntry failed with error {rc}.";
        return false;
    }

    private void ReadTcp4(List<NetworkConnectionInfo> list) =>
        IpHelper.WithTable((IntPtr b, ref int s) => IpHelper.GetExtendedTcpTable(b, ref s, true, IpHelper.AfInet, IpHelper.TcpTableOwnerPidAll, 0), buf =>
        {
            int n = Marshal.ReadInt32(buf);
            for (int i = 0; i < n; i++)
            {
                var row = buf + 4 + i * 24;
                var state = (TcpState)Marshal.ReadInt32(row);
                var local = new IPAddress((uint)Marshal.ReadInt32(row, 4));
                int lport = Port(Marshal.ReadInt32(row, 8));
                var remote = new IPAddress((uint)Marshal.ReadInt32(row, 12));
                int rport = Port(Marshal.ReadInt32(row, 16));
                int pid = Marshal.ReadInt32(row, 20);
                list.Add(Make(TransportProtocol.Tcp, local, lport, state == TcpState.Listen ? null : remote, rport, state, pid));
            }
        });

    private void ReadTcp6(List<NetworkConnectionInfo> list) =>
        IpHelper.WithTable((IntPtr b, ref int s) => IpHelper.GetExtendedTcpTable(b, ref s, true, IpHelper.AfInet6, IpHelper.TcpTableOwnerPidAll, 0), buf =>
        {
            int n = Marshal.ReadInt32(buf);
            var addr = new byte[16];
            for (int i = 0; i < n; i++)
            {
                var row = buf + 4 + i * 56;
                Marshal.Copy(row, addr, 0, 16);
                var local = new IPAddress(addr, (uint)Marshal.ReadInt32(row, 16));
                int lport = Port(Marshal.ReadInt32(row, 20));
                Marshal.Copy(row + 24, addr, 0, 16);
                var remote = new IPAddress(addr, (uint)Marshal.ReadInt32(row, 40));
                int rport = Port(Marshal.ReadInt32(row, 44));
                var state = (TcpState)Marshal.ReadInt32(row, 48);
                int pid = Marshal.ReadInt32(row, 52);
                list.Add(Make(TransportProtocol.Tcp, local, lport, state == TcpState.Listen ? null : remote, rport, state, pid));
            }
        });

    private void ReadUdp4(List<NetworkConnectionInfo> list) =>
        IpHelper.WithTable((IntPtr b, ref int s) => IpHelper.GetExtendedUdpTable(b, ref s, true, IpHelper.AfInet, IpHelper.UdpTableOwnerPid, 0), buf =>
        {
            int n = Marshal.ReadInt32(buf);
            for (int i = 0; i < n; i++)
            {
                var row = buf + 4 + i * 12;
                var local = new IPAddress((uint)Marshal.ReadInt32(row));
                list.Add(Make(TransportProtocol.Udp, local, Port(Marshal.ReadInt32(row, 4)), null, 0, TcpState.Unknown, Marshal.ReadInt32(row, 8)));
            }
        });

    private void ReadUdp6(List<NetworkConnectionInfo> list) =>
        IpHelper.WithTable((IntPtr b, ref int s) => IpHelper.GetExtendedUdpTable(b, ref s, true, IpHelper.AfInet6, IpHelper.UdpTableOwnerPid, 0), buf =>
        {
            int n = Marshal.ReadInt32(buf);
            var addr = new byte[16];
            for (int i = 0; i < n; i++)
            {
                var row = buf + 4 + i * 28;
                Marshal.Copy(row, addr, 0, 16);
                var local = new IPAddress(addr, (uint)Marshal.ReadInt32(row, 16));
                list.Add(Make(TransportProtocol.Udp, local, Port(Marshal.ReadInt32(row, 20)), null, 0, TcpState.Unknown, Marshal.ReadInt32(row, 24)));
            }
        });

    private NetworkConnectionInfo Make(TransportProtocol proto, IPAddress local, int lport, IPAddress? remote, int rport, TcpState state, int pid)
    {
        var (name, path) = processes.Resolve(pid);
        return new NetworkConnectionInfo(proto, local, lport, remote, rport, state, pid, name, path);
    }

    /// <summary>Ports are stored in network byte order in the low 16 bits.</summary>
    internal static int Port(int raw) => (raw & 0xFF) << 8 | (raw >> 8) & 0xFF;

    private static uint PortToRaw(int port) => (uint)((port & 0xFF) << 8 | (port >> 8) & 0xFF);

    private static uint ToRaw(IPAddress a) => BitConverter.ToUInt32(a.GetAddressBytes(), 0);
}
