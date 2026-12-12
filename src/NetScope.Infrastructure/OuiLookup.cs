using System.IO.Compression;
using System.Text;
using NetScope.Application;

namespace NetScope.Infrastructure;

/// <summary>
/// IEEE MA-L (24-bit OUI) vendor lookup. Uses the downloaded copy in the data folder when present,
/// otherwise the registry snapshot embedded at build time.
/// </summary>
public sealed class OuiLookup : IOuiLookup
{
    public const string RegistryUrl = "https://standards-oui.ieee.org/oui/oui.csv";
    public const string RandomizedVendor = "Randomized (private)";
    private const string ResourceName = "NetScope.oui.txt.gz";

    private readonly string _overridePath;
    private readonly HttpClient? _http;
    private Dictionary<uint, string>? _table;
    private string _source = "not loaded";

    public OuiLookup() : this(AppPaths.OuiOverride, null) { }

    public OuiLookup(string overridePath, HttpClient? http)
    {
        _overridePath = overridePath;
        _http = http;
    }

    public int EntryCount => Table.Count;
    public string SourceDescription { get { _ = Table; return _source; } }

    private Dictionary<uint, string> Table => _table ??= Load();

    public string? Lookup(string? mac)
    {
        if (!TryPrefix(mac, out uint prefix, out byte first)) return null;
        if (Table.TryGetValue(prefix, out var vendor)) return vendor;
        return (first & 0x02) != 0 ? RandomizedVendor : null;
    }

    public async Task<int> UpdateAsync(CancellationToken ct = default)
    {
        var http = _http ?? new HttpClient();
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, RegistryUrl);
            req.Headers.UserAgent.ParseAdd("NetScope/1.0");
            using var resp = await http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
            resp.EnsureSuccessStatusCode();
            await using var stream = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
            var table = ParseCsv(new StreamReader(stream, Encoding.UTF8));
            if (table.Count < 1000) throw new InvalidDataException($"The downloaded registry has only {table.Count} entries.");

            Directory.CreateDirectory(Path.GetDirectoryName(_overridePath)!);
            var tmp = _overridePath + ".tmp";
            await using (var fs = File.Create(tmp))
            await using (var gz = new GZipStream(fs, CompressionLevel.SmallestSize))
            await using (var w = new StreamWriter(gz, Encoding.UTF8))
                foreach (var (k, v) in table.OrderBy(kv => kv.Key)) await w.WriteLineAsync($"{k:X6}\t{v}").ConfigureAwait(false);
            File.Move(tmp, _overridePath, overwrite: true);

            _table = table;
            _source = $"IEEE registry downloaded {DateTime.Now:yyyy-MM-dd}";
            return table.Count;
        }
        finally
        {
            if (_http is null) http.Dispose();
        }
    }

    private Dictionary<uint, string> Load()
    {
        try
        {
            if (File.Exists(_overridePath))
            {
                using var fs = File.OpenRead(_overridePath);
                var t = ParseGz(fs);
                _source = $"IEEE registry downloaded {File.GetLastWriteTime(_overridePath):yyyy-MM-dd}";
                return t;
            }
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException) { /* fall back to embedded */ }

        using var res = typeof(OuiLookup).Assembly.GetManifestResourceStream(ResourceName);
        if (res is null) { _source = "unavailable"; return []; }
        _source = "Built-in IEEE registry snapshot";
        return ParseGz(res);
    }

    private static Dictionary<uint, string> ParseGz(Stream s)
    {
        using var gz = new GZipStream(s, CompressionMode.Decompress);
        using var r = new StreamReader(gz, Encoding.UTF8);
        var table = new Dictionary<uint, string>(48_000);
        while (r.ReadLine() is { } line)
        {
            int tab = line.IndexOf('\t');
            if (tab == 6 && uint.TryParse(line.AsSpan(0, 6), System.Globalization.NumberStyles.HexNumber, null, out uint k))
                table[k] = line[(tab + 1)..];
        }
        return table;
    }

    /// <summary>Parses the IEEE oui.csv format (Registry,Assignment,Organization Name,Organization Address).</summary>
    public static Dictionary<uint, string> ParseCsv(TextReader reader)
    {
        var table = new Dictionary<uint, string>(48_000);
        reader.ReadLine();
        while (reader.ReadLine() is { } line)
        {
            var f = Csv.SplitLine(line);
            if (f.Count < 3 || f[0] != "MA-L" || f[1].Length != 6) continue;
            if (uint.TryParse(f[1], System.Globalization.NumberStyles.HexNumber, null, out uint k))
                table[k] = string.Join(' ', f[2].Split(' ', StringSplitOptions.RemoveEmptyEntries));
        }
        return table;
    }

    private static bool TryPrefix(string? mac, out uint prefix, out byte first)
    {
        prefix = 0;
        first = 0;
        if (string.IsNullOrEmpty(mac)) return false;
        int nibbles = 0;
        foreach (char c in mac)
        {
            int v = c switch { >= '0' and <= '9' => c - '0', >= 'a' and <= 'f' => c - 'a' + 10, >= 'A' and <= 'F' => c - 'A' + 10, _ => -1 };
            if (v < 0) continue;
            prefix = prefix << 4 | (uint)v;
            if (++nibbles == 6) break;
        }
        if (nibbles < 6) return false;
        first = (byte)(prefix >> 16);
        return true;
    }
}

public static class Csv
{
    /// <summary>Splits one RFC 4180 line (quoted fields, doubled quotes).</summary>
    public static List<string> SplitLine(string line)
    {
        var fields = new List<string>();
        var sb = new StringBuilder();
        bool quoted = false;
        for (int i = 0; i < line.Length; i++)
        {
            char c = line[i];
            if (quoted)
            {
                if (c == '"' && i + 1 < line.Length && line[i + 1] == '"') { sb.Append('"'); i++; }
                else if (c == '"') quoted = false;
                else sb.Append(c);
            }
            else if (c == '"') quoted = true;
            else if (c == ',') { fields.Add(sb.ToString()); sb.Clear(); }
            else sb.Append(c);
        }
        fields.Add(sb.ToString());
        return fields;
    }

    /// <summary>Quotes a value when it contains a comma, quote or line break.</summary>
    public static string Escape(string? value)
    {
        if (string.IsNullOrEmpty(value)) return "";
        return value.IndexOfAny([',', '"', '\r', '\n']) >= 0 ? $"\"{value.Replace("\"", "\"\"")}\"" : value;
    }
}
