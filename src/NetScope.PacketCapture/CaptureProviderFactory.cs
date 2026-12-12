using System.Security.Principal;
using NetScope.Application;
using NetScope.Domain;

namespace NetScope.PacketCapture;

public sealed class CaptureProviderFactory(ISettingsStore settings, IPcapFileService files, IPacketPipeline pipeline) : ICaptureProviderFactory
{
    /// <summary>Overridable for tests.</summary>
    public Func<bool> NpcapAvailable { get; init; } = NpcapCaptureProvider.IsAvailable;
    public Func<bool> IsAdministrator { get; init; } = CheckAdministrator;

    public IEnumerable<ICaptureProvider> CreateLiveCandidates(NetworkAdapterInfo adapter, CompatibilityReport? report)
    {
        bool npcap = report?.CanCaptureLocally ?? true;
        if (npcap && NpcapAvailable()) yield return new NpcapCaptureProvider(adapter, settings.Current);
        if (IsAdministrator() && adapter.IPv4Addresses.Count > 0) yield return new RawSocketCaptureProvider(adapter);
        yield return new ConnectionTableProvider(adapter);
    }

    public ICaptureProvider CreateFileReplay(string path) => new PcapFileReplayProvider(path, files, () => pipeline.Pending);

    public static bool CheckAdministrator()
    {
        using var id = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
    }
}
