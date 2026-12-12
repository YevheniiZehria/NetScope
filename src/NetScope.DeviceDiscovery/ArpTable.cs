using System.Net;
using System.Runtime.InteropServices;

namespace NetScope.DeviceDiscovery;

/// <summary>Snapshot of the Windows IPv4 neighbour (ARP) table via GetIpNetTable.</summary>
internal static class ArpTable
{
    private const int RowSize = 24; // MIB_IPNETROW: index, physLen, phys[8], addr, type
    private const int TypeInvalid = 2;

    public static Dictionary<string, string> Read()
    {
        var result = new Dictionary<string, string>();
        int size = 0;
        if (NativeMethods.GetIpNetTable(IntPtr.Zero, ref size, false) != NativeMethods.ErrorInsufficientBuffer) return result;
        var buf = Marshal.AllocHGlobal(size);
        try
        {
            if (NativeMethods.GetIpNetTable(buf, ref size, false) != 0) return result;
            int count = Marshal.ReadInt32(buf);
            var mac = new byte[8];
            for (int i = 0; i < count; i++)
            {
                var row = buf + 4 + i * RowSize;
                if (Marshal.ReadInt32(row, 20) == TypeInvalid) continue;
                int len = Marshal.ReadInt32(row, 4);
                Marshal.Copy(row + 8, mac, 0, 8);
                var ip = new IPAddress((uint)Marshal.ReadInt32(row, 16)).ToString();
                if (DeviceClassifier.FormatMac(mac, len) is string m) result[ip] = m;
            }
        }
        finally { Marshal.FreeHGlobal(buf); }
        return result;
    }
}
