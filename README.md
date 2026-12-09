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
| Phase | Scope | State |
|---|---|---|
| 1 | Shell, DI, Serilog, themes, Simple/Expert mode, adapters, compatibility check, onboarding | **Done**: built, 13 tests pass, and the wizard and Overview were driven through UI Automation |
| 2 | Npcap capture pipeline | Not started |
| 3–10 | See plan | Not started |

Pages not yet implemented show an explicit "not implemented" notice and never display placeholder data.

## Known limitations (phase 1)
- No capture runs yet, so the coverage banner always says "Not monitoring".
- Hotspot detection is heuristic (Wi-Fi Direct virtual adapter or 192.168.137.1). Phase 8 replaces it with the WinRT tethering API.
- Monitor-mode detection needs Npcap's raw 802.11 option, then asks `WlanHelper.exe <guid> modes`. On this machine's Intel AX201 the driver reports only `managed`, so monitor mode is not possible with it.
- Firewall status is read from the registry policy keys only.
