using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using NetScope.Application;

namespace NetScope.Persistence;

/// <summary>CSV (RFC 4180, UTF-8 with BOM so Excel detects the encoding) and indented JSON export.</summary>
public sealed class ExportService : IExportService
{
    private static readonly JsonSerializerOptions Json = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter(), new IpAddressConverter() },
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    public async Task ExportCsvAsync<T>(string path, IEnumerable<T> rows, IReadOnlyList<ExportColumn<T>> columns, CancellationToken ct = default)
    {
        await using var w = new StreamWriter(path, false, new UTF8Encoding(true));
        await w.WriteLineAsync(string.Join(',', columns.Select(c => Escape(c.Header)))).ConfigureAwait(false);
        foreach (var r in rows)
        {
            ct.ThrowIfCancellationRequested();
            await w.WriteLineAsync(string.Join(',', columns.Select(c => Escape(Format(c.Value(r)))))).ConfigureAwait(false);
        }
    }

    public async Task ExportJsonAsync<T>(string path, IEnumerable<T> rows, CancellationToken ct = default)
    {
        await using var fs = File.Create(path);
        await JsonSerializer.SerializeAsync(fs, rows.ToList(), Json, ct).ConfigureAwait(false);
    }

    private static string? Format(object? v) => v switch
    {
        null => null,
        DateTimeOffset d => d.ToString("yyyy-MM-dd HH:mm:ss"),
        DateTime d => d.ToString("yyyy-MM-dd HH:mm:ss"),
        IFormattable f => f.ToString(null, System.Globalization.CultureInfo.InvariantCulture),
        _ => v.ToString(),
    };

    public static string Escape(string? value)
    {
        if (string.IsNullOrEmpty(value)) return "";
        return value.IndexOfAny([',', '"', '\r', '\n']) >= 0 ? $"\"{value.Replace("\"", "\"\"")}\"" : value;
    }

    private sealed class IpAddressConverter : JsonConverter<System.Net.IPAddress>
    {
        public override System.Net.IPAddress? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) =>
            reader.GetString() is { } s ? System.Net.IPAddress.Parse(s) : null;
        public override void Write(Utf8JsonWriter writer, System.Net.IPAddress value, JsonSerializerOptions options) => writer.WriteStringValue(value.ToString());
    }
}
