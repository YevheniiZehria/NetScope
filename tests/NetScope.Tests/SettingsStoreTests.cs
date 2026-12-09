using NetScope.Domain;
using NetScope.Infrastructure;

namespace NetScope.Tests;

public class SettingsStoreTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "netscope-tests-" + Guid.NewGuid().ToString("N"));
    private string PathFile => Path.Combine(_dir, "settings.json");

    [Fact]
    public void Defaults_are_safe_when_file_missing()
    {
        var s = new JsonSettingsStore(PathFile).Current;
        Assert.Equal(UiMode.Simple, s.Mode);
        Assert.False(s.OnboardingCompleted);
    }

    [Fact]
    public void Round_trips_values()
    {
        var a = new JsonSettingsStore(PathFile);
        a.Current.Mode = UiMode.Expert;
        a.Current.Theme = AppTheme.Light;
        a.Current.OnboardingCompleted = true;
        a.Current.SnapLength = 512;
        a.Save();

        var b = new JsonSettingsStore(PathFile).Current;
        Assert.Equal(UiMode.Expert, b.Mode);
        Assert.Equal(AppTheme.Light, b.Theme);
        Assert.True(b.OnboardingCompleted);
        Assert.Equal(512, b.SnapLength);
    }

    [Fact]
    public void Corrupt_file_falls_back_to_defaults()
    {
        Directory.CreateDirectory(_dir);
        File.WriteAllText(PathFile, "{ not json");
        Assert.Equal(UiMode.Simple, new JsonSettingsStore(PathFile).Current.Mode);
    }

    public void Dispose()
    {
        if (Directory.Exists(_dir)) Directory.Delete(_dir, true);
    }
}
