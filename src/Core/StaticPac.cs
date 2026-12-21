using System.Globalization;
using System.Text;
using System.Text.Json;

namespace DshProxy.Core;

/// <summary>One deterministic PAC for the local distribution service. No files, DNS or session state.</summary>
public static class StaticPac
{
    public const int MaxBytes = 65536;
    public const int MaxRules = 256;
    static string Text(string id)
    {
        using var stream = typeof(StaticPac).Assembly.GetManifestResourceStream("DshProxy.Core." + id)
            ?? throw new InvalidDataException();
        using var reader = new StreamReader(stream, new UTF8Encoding(false, true));
        return reader.ReadToEnd().ReplaceLineEndings("\n");
    }

    static readonly Lazy<Policy> Source = new(() => Policy.Read(Text("static-policy.json")));
    public static string PolicyVersion => Source.Value.Version(Mode.Compatible);

    sealed record Row(bool Exact, string Host, string Choices);
    static bool Within(string h, string suffix) =>
        h == suffix || h.EndsWith("." + suffix, StringComparison.Ordinal);

    static string Field(JsonElement from, string key) =>
        from.TryGetProperty(key, out var value) && value.ValueKind == JsonValueKind.String
            ? value.GetString()! : throw new InvalidDataException();

    static List<Row> Parse(ReadOnlyMemory<byte> input)
    {
        if (input.Length is 0 or > MaxBytes) throw new InvalidDataException();
        using var document = JsonDocument.Parse(input, new JsonDocumentOptions {
            MaxDepth = 4, AllowDuplicateProperties = false
        });
        var root = document.RootElement;
        if (root.ValueKind != JsonValueKind.Object || root.EnumerateObject().Count() != 2 ||
            !root.TryGetProperty("schema", out var version) || version.ValueKind != JsonValueKind.Number ||
            !version.TryGetInt32(out int n) || n != 1 ||
            !root.TryGetProperty("rules", out var entries) || entries.ValueKind != JsonValueKind.Array ||
            entries.GetArrayLength() > MaxRules) throw new InvalidDataException();
        List<Row> rows = [];
        foreach (var item in entries.EnumerateArray()) {
            if (item.ValueKind != JsonValueKind.Object || item.EnumerateObject().Count() != 4)
                throw new InvalidDataException();
            var match = Field(item,"match");
            var name = Field(item,"host");
            var desktop = Field(item,"desktop");
            var phone = Field(item,"phone");
            if (match is not ("exact" or "suffix") || desktop is not ("D" or "F") ||
                phone is not ("D" or "F")) throw new InvalidDataException();
            bool exact = match == "exact";
            var host = Host.Parse(name);
            bool cn = name == "cn" && !exact && rows.Count + 1 == entries.GetArrayLength();
            if (host.Kind != HostKind.Domain || host.Name != name ||
                (!cn && !name.Contains('.')) || Within(name,"localhost") ||
                Within(name,"internal") || Within(name,"home.arpa") ||
                Source.Value.Rules[0].Domains.Any(d => Within(name,d) || Within(d,name)) ||
                rows.Any(r => r.Exact ? exact && r.Host == name : Within(name,r.Host)))
                throw new InvalidDataException();
            rows.Add(new(exact,name,desktop+phone));
        }
        return rows;
    }

    public static string Compile(int port) => Render(port, []);
    public static string Compile(int port, ReadOnlyMemory<byte> overlay) => Render(port, Parse(overlay));

    static string Render(int port, List<Row> extra)
    {
        if (port is < 1024 or > 65535) throw new ArgumentOutOfRangeException(nameof(port));
        var rules = Source.Value.Rules;
        var list = new List<object[]>();
        string cn = "FF";
        foreach (var x in extra) {
            if (x.Host == "cn") cn = x.Choices;
            else list.Add([x.Exact,new[]{x.Host},x.Choices]);
        }
        foreach (var rule in rules.Skip(1))
            list.Add([rule.Exact,rule.Domains,rule.Desktop.ToString()+rule.Phone.ToString()]);
        return "var ONLY = \"PROXY 127.0.0.1:" + port.ToString(CultureInfo.InvariantCulture) + "\";\n" +
            "var DIRECT = \"DIRECT\";\nvar FALLBACK = ONLY + \"; DIRECT\";\n" +
            "var PHONE = ONLY.split(\" \")[1].split(\".\")[0] !== \"127\";\n" +
            "var PROTECTED = " + JsonSerializer.Serialize(rules[0].Domains) + ";\n" +
            "var RULES = " + JsonSerializer.Serialize(list) + ";\n" +
            "var CN = \"" + cn + "\";\n" +
            Text("pac-address.js").TrimEnd() + "\n" + Text("static-pac.js").TrimEnd() + "\n";
    }
}
