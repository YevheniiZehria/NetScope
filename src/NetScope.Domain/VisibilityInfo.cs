namespace NetScope.Domain;

/// <summary>Plain-language descriptions of each visibility level, shown on every dashboard.</summary>
public static class VisibilityInfo
{
    public static string Title(VisibilityLevel level) => level switch
    {
        VisibilityLevel.None => "Not monitoring",
        VisibilityLevel.LocalComputerOnly => "Local computer traffic only",
        VisibilityLevel.PartialNetwork => "Partial network visibility",
        VisibilityLevel.RouterProvided => "Router-provided traffic",
        VisibilityLevel.WirelessFrames => "Wireless frames available",
        VisibilityLevel.HotspotClients => "Hotspot client traffic",
        VisibilityLevel.ImportedCapture => "Imported capture",
        _ => level.ToString(),
    };

    public static string Explanation(VisibilityLevel level) => level switch
    {
        VisibilityLevel.None =>
            "No capture is running. Nothing is being observed.",
        VisibilityLevel.LocalComputerOnly =>
            "You see this computer's own traffic plus broadcast and multicast announcements from other devices. Other devices' private (unicast) traffic is NOT visible on Wi-Fi.",
        VisibilityLevel.PartialNetwork =>
            "Some traffic from other devices is visible, but not all of it. Totals per device may be incomplete.",
        VisibilityLevel.RouterProvided =>
            "Traffic is supplied by your router or a mirror port. Coverage depends on what the router forwards.",
        VisibilityLevel.WirelessFrames =>
            "Raw Wi-Fi frames are visible on one channel. Data inside WPA2/WPA3-protected frames stays encrypted.",
        VisibilityLevel.HotspotClients =>
            "This PC is the access point. Traffic of devices joined to its hotspot is visible; devices on other networks are not.",
        VisibilityLevel.ImportedCapture =>
            "You are viewing a saved file. It shows only what was recorded at the time; it is not live.",
        _ => string.Empty,
    };
}
