using System.Runtime.InteropServices;

namespace NetScope.Infrastructure.Interop;

internal static class IpHelper
{
    internal const int AfInet = 2;
    internal const int AfInet6 = 23;
    internal const int TcpTableOwnerPidAll = 5;
    internal const int UdpTableOwnerPid = 1;
    internal const int ErrorInsufficientBuffer = 122;
    internal const int MibTcpStateDeleteTcb = 12;

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    internal static extern int GetExtendedTcpTable(IntPtr table, ref int size, bool order, int af, int tableClass, int reserved);

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    internal static extern int GetExtendedUdpTable(IntPtr table, ref int size, bool order, int af, int tableClass, int reserved);

    [StructLayout(LayoutKind.Sequential)]
    internal struct MibTcpRow
    {
        public int State;
        public uint LocalAddr;
        public uint LocalPort;
        public uint RemoteAddr;
        public uint RemotePort;
    }

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    internal static extern int SetTcpEntry(ref MibTcpRow row);

    internal const int ProcessQueryLimitedInformation = 0x1000;

    [DllImport("kernel32.dll", SetLastError = true)]
    internal static extern IntPtr OpenProcess(int access, bool inherit, int pid);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode, EntryPoint = "QueryFullProcessImageNameW")]
    internal static extern bool QueryFullProcessImageName(IntPtr process, int flags, char[] buffer, ref int size);

    [DllImport("kernel32.dll")]
    internal static extern bool CloseHandle(IntPtr handle);

    internal delegate int TableCall(IntPtr buffer, ref int size);

    /// <summary>Calls a GetExtended*Table function with a correctly sized buffer and passes it to <paramref name="read"/>.</summary>
    internal static void WithTable(TableCall call, Action<IntPtr> read)
    {
        int size = 0;
        if (call(IntPtr.Zero, ref size) != ErrorInsufficientBuffer) return;
        for (int attempt = 0; attempt < 4; attempt++)
        {
            size += 4096; // the table can grow between calls
            var buf = Marshal.AllocHGlobal(size);
            try
            {
                int rc = call(buf, ref size);
                if (rc == 0) { read(buf); return; }
                if (rc != ErrorInsufficientBuffer) return;
            }
            finally { Marshal.FreeHGlobal(buf); }
        }
    }
}
