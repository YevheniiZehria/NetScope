using System.Net;

namespace NetScope.Domain;

/// <summary>A socket from the Windows TCP/UDP tables, with its owning process.</summary>
public sealed record NetworkConnectionInfo(
    TransportProtocol Protocol,
    IPAddress LocalAddress,
    int LocalPort,
    IPAddress? RemoteAddress,
    int RemotePort,
    TcpState State,
    int ProcessId,
    string ProcessName,
    string? ProcessPath)
{
    public string LocalEndpoint => Format(LocalAddress, LocalPort);
    public string RemoteEndpoint => RemoteAddress is null ? "*" : Format(RemoteAddress, RemotePort);
    public string StateText => Protocol == TransportProtocol.Udp ? "—" : State switch
    {
        TcpState.Established => "ESTABLISHED", TcpState.Listen => "LISTEN", TcpState.SynSent => "SYN_SENT",
        TcpState.SynReceived => "SYN_RCVD", TcpState.TimeWait => "TIME_WAIT", TcpState.CloseWait => "CLOSE_WAIT",
        TcpState.FinWait1 => "FIN_WAIT_1", TcpState.FinWait2 => "FIN_WAIT_2", TcpState.LastAck => "LAST_ACK",
        TcpState.Closing => "CLOSING", TcpState.Closed => "CLOSED", TcpState.DeleteTcb => "DELETE_TCB", _ => "UNKNOWN",
    };

    public FlowKey? Flow => RemoteAddress is null || RemotePort == 0
        ? null
        : FlowKey.Create(Protocol, LocalAddress, (ushort)LocalPort, RemoteAddress, (ushort)RemotePort);

    private static string Format(IPAddress a, int port) =>
        a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? $"[{a}]:{port}" : $"{a}:{port}";
}
