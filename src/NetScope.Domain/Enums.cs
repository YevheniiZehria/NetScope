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

public enum Severity { Informational, Low, Medium, High }

public enum CaptureState { Stopped, Starting, Running, Paused, Stopping, Faulted }

public enum UiMode { Simple, Expert }

public enum AppTheme { Dark, Light }

public enum CheckStatus { Ok, Warning, Unavailable }

public enum DeviceType { Endpoint, Gateway, LocalHost }
