using System.Collections.Concurrent;
using System.Diagnostics;
using NetScope.Application;
using NetScope.Infrastructure.Interop;

namespace NetScope.Infrastructure;

/// <summary>PID → process name and image path, cached for 30 seconds. Protected processes resolve to their name only.</summary>
public sealed class ProcessResolver : IProcessResolver
{
    private static readonly TimeSpan Ttl = TimeSpan.FromSeconds(30);
    private readonly ConcurrentDictionary<int, (string Name, string? Path, DateTime At)> _cache = new();

    public (string Name, string? Path) Resolve(int processId)
    {
        if (processId == 0) return ("System Idle Process", null);
        if (processId == 4) return ("System", null);
        var now = DateTime.UtcNow;
        if (_cache.TryGetValue(processId, out var c) && now - c.At < Ttl) return (c.Name, c.Path);

        string? path = QueryPath(processId);
        string name;
        if (path is not null) name = Path.GetFileNameWithoutExtension(path);
        else
        {
            try { using var p = Process.GetProcessById(processId); name = p.ProcessName; }
            catch (ArgumentException) { name = $"PID {processId} (exited)"; }
            catch (InvalidOperationException) { name = $"PID {processId}"; }
        }
        _cache[processId] = (name, path, now);
        if (_cache.Count > 4096) foreach (var k in _cache.Where(kv => now - kv.Value.At > Ttl).Select(kv => kv.Key).ToList()) _cache.TryRemove(k, out _);
        return (name, path);
    }

    private static string? QueryPath(int pid)
    {
        var h = IpHelper.OpenProcess(IpHelper.ProcessQueryLimitedInformation, false, pid);
        if (h == IntPtr.Zero) return null;
        try
        {
            var buf = new char[1024];
            int size = buf.Length;
            return IpHelper.QueryFullProcessImageName(h, 0, buf, ref size) ? new string(buf, 0, size) : null;
        }
        finally { IpHelper.CloseHandle(h); }
    }
}
