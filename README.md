# NetScope – Advanced Network Traffic Analyzer

Defensive network monitoring for networks you own or administer. WPF / .NET 8.

## Build & run
```
dotnet build NetScope.sln
dotnet test
src/NetScope.Desktop/bin/Debug/net8.0-windows/NetScope.Desktop.exe
```
Requires the .NET 8 SDK and [Npcap](https://npcap.com) (WinPcap-compatible mode). Run as administrator for full capture rights.

Data folder: `%LOCALAPPDATA%\NetScope` (settings, logs, captures).

## Status
| Area | Scope | State |
|---|---|---|
| Shell | DI, Serilog, themes, Simple/Expert mode, adapters, compatibility check, onboarding | **Done** |
| Contracts | Domain records (packets, protocol tree, flows, connections, alerts, traffic) and Application interfaces | **Done** |
| Persistence | SQLite (WAL, Dapper): devices, alerts, minute traffic roll-ups, capture sessions; CSV/JSON export | **Done** |
| Infrastructure | Embedded IEEE OUI database (40k vendors) + updater, IP Helper TCP/UDP tables with owning process, kill connection, RDAP lookup | **Done** |
| Capture | Npcap (BPF, promiscuous) → raw socket (admin) → connection-table fallback; bounded drop-oldest pipeline; ring buffer; pcap/pcapng read, pcap write, rotating recorder | **Done** |
| Protocols | Ethernet, 802.1Q, ARP, IPv4/IPv6, ICMP/ICMPv6, TCP, UDP, DNS/mDNS/LLMNR, NetBIOS-NS, HTTP, TLS ClientHello (SNI/ALPN), DHCP, SSDP, FTP, Telnet; display filter | **Done** |
| Discovery | Active ping/ARP/TCP-probe scan + passive ARP/DHCP/mDNS/NetBIOS/SSDP, OS/type fingerprinting, aliases | **Done** |
| Analytics | Per-second bandwidth, protocol hierarchy, top IPs/domains/processes/MACs, per-connection bytes | **Done** |
| Security | ARP spoofing, port scan / SYN flood, new device, clear-text credentials, DNS tunnelling | **Done** |
| UI | Overview, Devices + network map, Live Packets (grid/tree/hex), Connections, Analytics, Security, Settings | **Done** |

`dotnet build NetScope.sln -warnaserror` is clean and `dotnet test` runs 130 tests. Live Npcap capture, tree/hex sync, analytics and passive discovery were verified on this machine through UI Automation.

## Known limitations
- The default snap length (256 bytes, a privacy setting) can cut off TLS server names in large ClientHellos and DHCP host-name options. Raise it in Settings › Capture for fuller dissection.
- On Wi-Fi only this computer's own traffic plus broadcast/multicast is visible; the coverage banner says so.
- Without Npcap, capture needs administrator rights (raw socket, IPv4 only, no BPF). Without either, NetScope falls back to the connection table: Connections works but there are no packets, and per-connection byte counts show 0.
- Closing a connection needs administrator rights (IPv4 TCP only, Windows `SetTcpEntry`).
- RDAP owner lookups send the remote IP to rdap.org, and only when you click the button.
- Hotspot detection is heuristic (Wi-Fi Direct virtual adapter or 192.168.137.1). Phase 8 replaces it with the WinRT tethering API.
- Monitor-mode detection needs Npcap's raw 802.11 option, then asks `WlanHelper.exe <guid> modes`. On this machine's Intel AX201 the driver reports only `managed`, so monitor mode is not possible with it.
- Firewall status is read from the registry policy keys only.
