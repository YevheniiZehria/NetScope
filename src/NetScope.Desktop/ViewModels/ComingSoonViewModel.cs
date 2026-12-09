namespace NetScope.Desktop.ViewModels;

/// <summary>Honest placeholder for pages not yet implemented — never shows fake data.</summary>
public sealed record ComingSoonViewModel(string Title, int Phase, string Description)
{
    public string PhaseText => $"Not implemented yet — planned for development phase {Phase}. No data is shown here until it is real.";
}
