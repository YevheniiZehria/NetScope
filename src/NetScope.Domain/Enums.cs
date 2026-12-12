namespace NetScope.Domain;

/// <summary>How much of the network the active capture source can actually see.</summary>
public enum VisibilityLevel
{
    None,
    LocalComputerOnly,
    PartialNetwork,
    RouterProvided,
    WirelessFrames,
    HotspotClients,
    ImportedCapture,
}

public enum Severity { Informational, Low, Medium, High, Critical }

public enum CaptureState { Stopped, Starting, Running, Paused, Stopping, Faulted }

public enum UiMode { Simple, Expert }

public enum AppTheme { Dark, Light }

public enum CheckStatus { Ok, Warning, Unavailable }

public enum DeviceType { Endpoint, Gateway, LocalHost, Computer, Phone, Printer, MediaDevice, IoT, Nas, NetworkDevice }

/// <summary>Highest protocol identified in a frame; drives colour-coding and statistics.</summary>
public enum ProtocolKind
{
    Unknown, Ethernet, Arp, IPv4, IPv6, Icmp, IcmpV6, Tcp, Udp,
    Dns, Mdns, Llmnr, Http, Tls, Dhcp, Ssdp, NetBios, Ftp, Telnet, Ssh, Smb, Rdp, Ntp, Quic,
}

/// <summary>How a device became known. A device usually has several.</summary>
[Flags]
public enum DiscoverySource
{
    None = 0,
    ActiveScan = 1,
    Arp = 2,
    Dhcp = 4,
    Mdns = 8,
    NetBios = 16,
    Ssdp = 32,
    Traffic = 64,
    Stored = 128,
}

public enum TransportProtocol { Tcp, Udp }

/// <summary>TCP connection states; numeric values match MIB_TCP_STATE.</summary>
public enum TcpState
{
    Unknown = 0, Closed = 1, Listen = 2, SynSent = 3, SynReceived = 4, Established = 5, FinWait1 = 6, FinWait2 = 7,
    CloseWait = 8, Closing = 9, LastAck = 10, TimeWait = 11, DeleteTcb = 12,
}

[Flags]
public enum TcpFlags : byte { None = 0, Fin = 1, Syn = 2, Rst = 4, Psh = 8, Ack = 16, Urg = 32, Ece = 64, Cwr = 128 }
