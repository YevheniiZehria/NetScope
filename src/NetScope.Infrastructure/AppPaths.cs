namespace NetScope.Infrastructure;

public static class AppPaths
{
    public static string Root { get; } = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "NetScope");
    public static string Settings => Path.Combine(Root, "settings.json");
    public static string Logs => Path.Combine(Root, "logs");
    public static string Captures => Path.Combine(Root, "captures");
    public static string Database => Path.Combine(Root, "netscope.db");
    public static string OuiOverride => Path.Combine(Root, "oui.txt.gz");
}
