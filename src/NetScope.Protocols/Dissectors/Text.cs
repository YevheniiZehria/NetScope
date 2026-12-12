using System.Text;
using NetScope.Domain;

namespace NetScope.Protocols.Dissectors;

internal static class TextLines
{
    /// <summary>Splits the ASCII header block (up to the blank line or the end of the captured data) into lines with their offsets.</summary>
    public static List<(string Line, int Offset, int Length)> Read(DissectContext ctx, int max = 8192)
    {
        var lines = new List<(string, int, int)>();
        int start = ctx.Offset, end = Math.Min(ctx.End, start + max);
        int ls = start;
        for (int i = start; i < end; i++)
        {
            if (ctx.Data[i] != (byte)'\n') continue;
            int le = i > ls && ctx.Data[i - 1] == (byte)'\r' ? i - 1 : i;
            if (le == ls) { lines.Add(("", ls, i + 1 - ls)); return lines; }
            lines.Add((Encoding.ASCII.GetString(ctx.Data, ls, le - ls), ls, i + 1 - ls));
            ls = i + 1;
        }
        if (ls < end) lines.Add((Encoding.ASCII.GetString(ctx.Data, ls, end - ls), ls, end - ls));
        return lines;
    }

    public static (string Name, string Value)? Header(string line)
    {
        int c = line.IndexOf(':');
        return c <= 0 ? null : (line[..c].Trim(), line[(c + 1)..].Trim());
    }
}

public sealed class HttpDissector : IProtocolDissector
{
    private static readonly string[] Methods = ["GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT ", "TRACE "];

    public string Id => LayerIds.Http;

    public static bool LooksLikeHttp(ReadOnlySpan<byte> p)
    {
        if (p.Length < 5) return false;
        if (p.StartsWith("HTTP/1."u8)) return true;
        foreach (var m in Methods)
            if (p.Length > m.Length && Encoding.ASCII.GetString(p[..m.Length]) == m) return true;
        return false;
    }

    public void Dissect(DissectContext ctx)
    {
        if (!LooksLikeHttp(ctx.Payload))
        {
            ctx.SetProtocol(ProtocolKind.Http, "HTTP", $"Continuation ({ctx.Remaining} bytes)");
            ctx.Layer("Hypertext Transfer Protocol (continuation)", ctx.Offset, ctx.Remaining);
            ctx.Offset = ctx.End;
            return;
        }
        var lines = TextLines.Read(ctx);
        var first = lines[0].Line;
        HttpInfo info;
        if (first.StartsWith("HTTP/1.", StringComparison.Ordinal))
        {
            var parts = first.Split(' ', 3);
            info = new HttpInfo
            {
                IsRequest = false, Version = parts[0], StatusCode = parts.Length > 1 && int.TryParse(parts[1], out int sc) ? sc : null,
                Reason = parts.Length > 2 ? parts[2] : null,
            };
        }
        else
        {
            var parts = first.Split(' ', 3);
            info = new HttpInfo { IsRequest = true, Method = parts[0], Uri = parts.Length > 1 ? parts[1] : null, Version = parts.Length > 2 ? parts[2] : null };
        }

        int headerEnd = lines[^1].Offset + lines[^1].Length;
        var n = ctx.Layer("Hypertext Transfer Protocol", ctx.Offset, headerEnd - ctx.Offset);
        n?.Add(info.IsRequest ? "Request line" : "Status line", first, lines[0].Offset, lines[0].Length);
        foreach (var (line, off, len) in lines.Skip(1))
        {
            if (line.Length == 0) break;
            if (TextLines.Header(line) is not { } h) continue;
            switch (h.Name.ToLowerInvariant())
            {
                case "host": info.Host = h.Value; break;
                case "user-agent": info.UserAgent = h.Value; break;
                case "content-type": info.ContentType = h.Value; break;
                case "authorization" or "proxy-authorization" when h.Value.StartsWith("Basic ", StringComparison.OrdinalIgnoreCase):
                    info.HasBasicAuth = true;
                    break;
            }
            n?.Add(h.Name, h.Name.Contains("authorization", StringComparison.OrdinalIgnoreCase) ? Redact(h.Value) : h.Value, off, len);
        }
        if (info.HasBasicAuth) ctx.Details.CleartextCredentialProtocol = "HTTP Basic authentication";
        ctx.Details.Http = info;
        string summary = info.IsRequest
            ? $"{info.Method} {info.Uri}{(info.Host is null ? "" : $" (Host: {info.Host})")}"
            : $"{info.StatusCode} {info.Reason}{(info.ContentType is null ? "" : $" ({info.ContentType})")}";
        ctx.SetProtocol(ProtocolKind.Http, "HTTP", summary);
        if (ctx.End > headerEnd) n?.AddChild($"Body ({ctx.End - headerEnd} bytes captured)", headerEnd, ctx.End - headerEnd);
        ctx.Offset = ctx.End;
    }

    /// <summary>Shows the scheme but never the credential itself.</summary>
    private static string Redact(string v)
    {
        int sp = v.IndexOf(' ');
        return sp < 0 ? "[redacted]" : v[..sp] + " [redacted]";
    }
}

public sealed class SsdpDissector : IProtocolDissector
{
    public string Id => LayerIds.Ssdp;

    public void Dissect(DissectContext ctx)
    {
        var lines = TextLines.Read(ctx);
        var info = new SsdpInfo { StartLine = lines.Count > 0 ? lines[0].Line : "" };
        var n = ctx.Layer("Simple Service Discovery Protocol", ctx.Offset, ctx.Remaining);
        foreach (var (line, off, len) in lines)
        {
            if (line.Length == 0) break;
            if (TextLines.Header(line) is { } h)
            {
                switch (h.Name.ToUpperInvariant())
                {
                    case "SERVER": info.Server = h.Value; break;
                    case "LOCATION": info.Location = h.Value; break;
                    case "ST" or "NT": info.SearchTarget = h.Value; break;
                    case "USN": info.Usn = h.Value; break;
                }
            }
            n?.Add(off == ctx.Offset ? "Start line" : TextLines.Header(line)?.Name ?? "Line", off == ctx.Offset ? line : TextLines.Header(line)?.Value ?? line, off, len);
        }
        ctx.Details.Ssdp = info;
        ctx.SetProtocol(ProtocolKind.Ssdp, "SSDP", $"{info.StartLine}{(info.SearchTarget is null ? "" : $" {info.SearchTarget}")}");
        ctx.Offset = ctx.End;
    }
}

public sealed class FtpDissector : IProtocolDissector
{
    public string Id => LayerIds.Ftp;

    public void Dissect(DissectContext ctx)
    {
        var lines = TextLines.Read(ctx, 1024);
        string first = lines.Count > 0 ? lines[0].Line : "";
        bool cred = first.StartsWith("USER ", StringComparison.OrdinalIgnoreCase) || first.StartsWith("PASS ", StringComparison.OrdinalIgnoreCase);
        string shown = first.StartsWith("PASS ", StringComparison.OrdinalIgnoreCase) ? "PASS [redacted]" : first;
        if (cred) ctx.Details.CleartextCredentialProtocol = "FTP";
        var n = ctx.Layer("File Transfer Protocol (FTP)", ctx.Offset, ctx.Remaining);
        n?.Add(ctx.Details.DstPort == 21 ? "Request" : "Response", shown, ctx.Offset, lines.Count > 0 ? lines[0].Length : ctx.Remaining);
        ctx.SetProtocol(ProtocolKind.Ftp, "FTP", (ctx.Details.DstPort == 21 ? "Request: " : "Response: ") + shown);
        ctx.Offset = ctx.End;
    }
}

public sealed class TelnetDissector : IProtocolDissector
{
    public string Id => LayerIds.Telnet;

    public void Dissect(DissectContext ctx)
    {
        ctx.Details.CleartextCredentialProtocol = "Telnet";
        ctx.Layer("Telnet", ctx.Offset, ctx.Remaining)?.Add("Data", Format.Ascii(ctx.Payload, 64), ctx.Offset, ctx.Remaining);
        ctx.SetProtocol(ProtocolKind.Telnet, "TELNET", $"Telnet data ({ctx.Remaining} bytes)");
        ctx.Offset = ctx.End;
    }
}
