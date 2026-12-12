using System.Net;
using System.Text;
using System.Text.Json;
using NetScope.Application;

namespace NetScope.Infrastructure;

/// <summary>WHOIS replacement: queries the public RDAP bootstrap service (rdap.org), only when the user asks.</summary>
public sealed class RdapClient(HttpClient http) : IWhoisClient
{
    public async Task<string> LookupAsync(IPAddress address, CancellationToken ct = default)
    {
        if (IsPrivate(address)) return $"{address} is a private / local address; it is not registered in public WHOIS/RDAP.";
        using var req = new HttpRequestMessage(HttpMethod.Get, $"https://rdap.org/ip/{address}");
        req.Headers.Accept.ParseAdd("application/rdap+json");
        req.Headers.UserAgent.ParseAdd("NetScope/1.0");
        using var resp = await http.SendAsync(req, ct).ConfigureAwait(false);
        if (!resp.IsSuccessStatusCode) return $"RDAP lookup failed: HTTP {(int)resp.StatusCode} {resp.ReasonPhrase}.";
        using var doc = await JsonDocument.ParseAsync(await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false), cancellationToken: ct).ConfigureAwait(false);
        return Format(doc.RootElement);
    }

    public static string Format(JsonElement root)
    {
        var sb = new StringBuilder();
        void Line(string label, string? value) { if (!string.IsNullOrWhiteSpace(value)) sb.AppendLine($"{label,-12} {value}"); }
        Line("Network:", Str(root, "name"));
        Line("Handle:", Str(root, "handle"));
        string? start = Str(root, "startAddress"), end = Str(root, "endAddress");
        if (start is not null) Line("Range:", $"{start} – {end}");
        Line("Country:", Str(root, "country"));
        Line("Type:", Str(root, "type"));
        if (root.TryGetProperty("entities", out var ents) && ents.ValueKind == JsonValueKind.Array)
            foreach (var e in ents.EnumerateArray())
            {
                string roles = e.TryGetProperty("roles", out var r) && r.ValueKind == JsonValueKind.Array
                    ? string.Join(", ", r.EnumerateArray().Select(x => x.GetString())) : "entity";
                Line($"{Cap(roles)}:", VcardName(e) ?? Str(e, "handle"));
            }
        if (root.TryGetProperty("remarks", out var rem) && rem.ValueKind == JsonValueKind.Array)
            foreach (var x in rem.EnumerateArray().Take(2))
                if (x.TryGetProperty("description", out var d) && d.ValueKind == JsonValueKind.Array)
                    Line("Remark:", string.Join(" ", d.EnumerateArray().Select(v => v.GetString())));
        return sb.Length == 0 ? "No registration data returned." : sb.ToString();
    }

    private static string Cap(string s) => s.Length == 0 ? s : char.ToUpperInvariant(s[0]) + s[1..];

    private static string? Str(JsonElement e, string name) =>
        e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    private static string? VcardName(JsonElement e)
    {
        if (!e.TryGetProperty("vcardArray", out var v) || v.ValueKind != JsonValueKind.Array || v.GetArrayLength() < 2) return null;
        foreach (var item in v[1].EnumerateArray())
            if (item.ValueKind == JsonValueKind.Array && item.GetArrayLength() >= 4 && item[0].GetString() == "fn")
                return item[3].ToString();
        return null;
    }

    public static bool IsPrivate(IPAddress a)
    {
        if (IPAddress.IsLoopback(a)) return true;
        if (a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6)
            return a.IsIPv6LinkLocal || a.IsIPv6SiteLocal || a.IsIPv6UniqueLocal || a.IsIPv6Multicast;
        var b = a.GetAddressBytes();
        return b[0] == 10 || b[0] == 127 || (b[0] == 172 && b[1] >= 16 && b[1] <= 31) || (b[0] == 192 && b[1] == 168)
               || (b[0] == 169 && b[1] == 254) || (b[0] == 100 && b[1] >= 64 && b[1] <= 127) || b[0] >= 224;
    }
}
