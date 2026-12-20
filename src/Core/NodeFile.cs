using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace DshProxy.Core;

public sealed record ImportRow(int Index, [property: JsonIgnore] PersonalNode? Node, string Code, bool Dedicated)
{
    [JsonIgnore] public PendingTrust? Pending {get;internal init;}
    public override string ToString() =>
        $"导入行 {Index}：{Code}{(Dedicated ? "，专用" : "")}";
}

public static class NodeFile
{
    const int MaxBytes = 512 * 1024;
    const int MaxRows = 512;
    const int MaxNodes = 32;

    enum FKind { String, Number, Bool, Null, Complex }

    readonly record struct FVal(FKind Kind, string Text, bool Quoted, bool Json);

    readonly record struct YLine(int Indent, string Content, bool Blank, bool CommentOnly);

    sealed class YamlItem
    {
        public string FirstContent { get; init; } = "";
        public int FirstIndent { get; init; } = -1;
        public List<YLine> Lines { get; } = new();
    }

    sealed class ImportState
    {
        public int BaselineCount { get; }
        public int AcceptedCount { get; set; }
        public HashSet<string> Names { get; } = new(StringComparer.OrdinalIgnoreCase);
        public HashSet<string> Endpoints { get; } = new(StringComparer.Ordinal);

        public ImportState(IReadOnlyList<PersonalNode> existing)
        {
            int count = 0;
            foreach (var node in existing)
            {
                if (node is null) continue;
                count++;
                Names.Add(node.Name);
                Endpoints.Add(EndpointKey(node));
            }
            BaselineCount = count;
        }
    }

    static readonly FVal NullVal = new(FKind.Null, "", false, false);
    static readonly FVal ComplexVal = new(FKind.Complex, "", false, false);

    static readonly HashSet<string> AllowedFields = new(StringComparer.Ordinal)
    {
        "name", "server", "port", "password", "sni", "type",
        "obfs", "obfs-password", "dedicated", "skip-cert-verify", "fingerprint"
    };

    static readonly HashSet<string> TrustFields = new(StringComparer.Ordinal)
    {
        "ca", "ca-str", "client-fingerprint", "certificate",
        "private-key", "tls", "reality-opts", "servername", "trust", "cert", "key", "ca-certificate"
    };

    public static IReadOnlyList<ImportRow> Parse(string text, IReadOnlyList<PersonalNode> existing)
    {
        var baseline = existing ?? Array.Empty<PersonalNode>();
        if (text is null) return Global("missing");
        if (Encoding.UTF8.GetByteCount(text) > MaxBytes) return Global("overflow");
        if (text.Length > 0 && text[0] == '\uFEFF') text = text[1..];
        if (ContainsForbiddenControl(text)) return Global("syntax");
        var trimmed = text.TrimStart();
        if (trimmed.Length == 0) return Global("missing");
        return trimmed[0] == '{'
            ? ParseJson(text, baseline)
            : ParseYaml(text, baseline);
    }

    static IReadOnlyList<ImportRow> Global(string code) =>
        new[] { new ImportRow(-1, null, code, false) };

    static bool ContainsForbiddenControl(string text)
    {
        for (int i = 0; i < text.Length; i++)
        {
            char c = text[i];
            if (char.IsControl(c) && c != '\t' && c != '\r' && c != '\n') return true;
            if (c is '\u2028' or '\u2029') return true;
            if (char.IsHighSurrogate(c))
            {
                if (i + 1 >= text.Length || !char.IsLowSurrogate(text[i + 1])) return true;
                i++;
            }
            else if (char.IsLowSurrogate(c))
            {
                return true;
            }
        }
        return false;
    }

    static bool WellFormed(string s)
    {
        for (int i = 0; i < s.Length; i++)
        {
            char c = s[i];
            if (char.IsHighSurrogate(c))
            {
                if (i + 1 >= s.Length || !char.IsLowSurrogate(s[i + 1])) return false;
                i++;
            }
            else if (char.IsLowSurrogate(c))
            {
                return false;
            }
        }
        return true;
    }

    static string EndpointKey(PersonalNode node) =>
        node.Variant();

    static ImportRow BuildRow(int index, Dictionary<string, FVal> fields, ImportState state)
    {
        string code = ValidateFields(fields, out var node, out bool dedicated);
        if(code=="confirm"&&node!=null)return new ImportRow(index,null,"trust",dedicated){Pending=new PendingTrust(node)};
        if (code != "ok") return new ImportRow(index, null, code, false);
        if (node is null) return new ImportRow(index, null, "invalid", false);
        if (state.Names.Contains(node.Name))
            return new ImportRow(index, null, "duplicate", false);
        string endpoint = EndpointKey(node);
        if (state.Endpoints.Contains(endpoint))
            return new ImportRow(index, null, "duplicate", false);
        if (state.BaselineCount + state.AcceptedCount >= MaxNodes)
            return new ImportRow(index, null, "limit", false);
        state.Names.Add(node.Name);
        state.Endpoints.Add(endpoint);
        state.AcceptedCount++;
        return new ImportRow(index, node, "ok", dedicated);
    }

    static string ValidateFields(Dictionary<string, FVal> f, out PersonalNode? node, out bool dedicated)
    {
        node = null;
        dedicated = false;

        foreach (var key in f.Keys)
            if (TrustFields.Contains(key))
                return "trust";
        bool skipped=false;
        if(f.TryGetValue("skip-cert-verify",out var scv)&&!TryParseBool(scv,out skipped))return "trust";
        string? pin=null;
        if(f.TryGetValue("fingerprint",out var fp)){
            if(skipped||fp.Kind!=FKind.String)return "trust";
            try{pin=TransportProfile.NormalizePin(fp.Text);}catch(ArgumentException){return "trust";}
        }
        TransportProfile profile;
        try{
            profile=TransportProfile.Parse(TransportProfile.Fields.Select(key=>{
                if(!f.TryGetValue(key,out var field))return null;
                if(field.Kind is not (FKind.Number or FKind.String))throw new ArgumentException();
                return field.Text;
            }).ToArray());
        }catch(ArgumentException){return "profile";}
        foreach (var key in f.Keys)
            if (!AllowedFields.Contains(key)&&!TransportProfile.Fields.Contains(key))
                return "unsupported";

        if (!f.TryGetValue("type", out var typeVal)) return "missing";
        if (typeVal.Kind == FKind.Null) return "missing";
        if (typeVal.Kind != FKind.String) return "invalid";
        if (typeVal.Text != "hysteria2") return "type";

        if (!f.TryGetValue("sni", out var sniVal)) return "trust";
        if (sniVal.Kind == FKind.Null) return "trust";
        if (sniVal.Kind != FKind.String) return "invalid";
        if (!WellFormed(sniVal.Text) || string.IsNullOrWhiteSpace(sniVal.Text)) return "trust";

        if (!f.TryGetValue("password", out var pwVal)) return "password";
        if (pwVal.Kind == FKind.Null) return "password";
        if (pwVal.Kind != FKind.String) return "invalid";
        if (!WellFormed(pwVal.Text) || string.IsNullOrWhiteSpace(pwVal.Text)) return "password";

        if (!f.TryGetValue("name", out var nameVal)) return "missing";
        if (nameVal.Kind == FKind.Null) return "missing";
        if (nameVal.Kind != FKind.String || !WellFormed(nameVal.Text) ||
            string.IsNullOrWhiteSpace(nameVal.Text)) return "invalid";

        if (!f.TryGetValue("server", out var serverVal)) return "missing";
        if (serverVal.Kind == FKind.Null) return "missing";
        if (serverVal.Kind != FKind.String || !WellFormed(serverVal.Text) ||
            string.IsNullOrWhiteSpace(serverVal.Text)) return "invalid";

        if (!f.TryGetValue("port", out var portVal)) return "missing";
        if (portVal.Kind == FKind.Null) return "missing";
        string portText;
        if (portVal.Kind == FKind.Number && portVal.Json) portText = portVal.Text;
        else if (portVal.Kind == FKind.String) portText = portVal.Text;
        else return "invalid";
        if (portText.Length is < 1 or > 5 || portText[0] == '0') return "invalid";
        foreach (char ch in portText)
            if (!char.IsAsciiDigit(ch)) return "invalid";
        if (!int.TryParse(portText, NumberStyles.None, CultureInfo.InvariantCulture, out int portNumber)
            || portNumber is < 1 or > 65535) return "invalid";

        bool ded = false;
        if (f.TryGetValue("dedicated", out var dedVal))
        {
            if (!TryParseBool(dedVal, out ded)) return "invalid";
        }

        string obfs = "";
        if (f.TryGetValue("obfs", out var obfsVal))
        {
            if (obfsVal.Kind == FKind.Null) return "invalid";
            if (obfsVal.Kind != FKind.String || !WellFormed(obfsVal.Text)) return "invalid";
            if (obfsVal.Text != "salamander") return "unsupported";
            if (!f.TryGetValue("obfs-password", out var opVal) || opVal.Kind == FKind.Null)
                return "missing";
            if (opVal.Kind != FKind.String) return "invalid";
            if (!WellFormed(opVal.Text) || string.IsNullOrWhiteSpace(opVal.Text)) return "missing";
            obfs = opVal.Text;
        }
        else if (f.ContainsKey("obfs-password"))
        {
            return "invalid";
        }

        try
        {
            var created = PersonalNode.Create(nameVal.Text, serverVal.Text, portText,
                pwVal.Text, sniVal.Text, obfs,pin,profile);
            node = created;
            dedicated = ded;
            return skipped?"confirm":"ok";
        }
        catch (ArgumentException)
        {
            return "invalid";
        }
    }

    static bool TryParseBool(FVal value, out bool result)
    {
        if (value.Kind == FKind.Bool && value.Json)
        {
            result = value.Text == "true";
            return true;
        }
        if (value.Kind == FKind.String && !value.Json && !value.Quoted)
        {
            if (value.Text == "true") { result = true; return true; }
            if (value.Text == "false") { result = false; return true; }
        }
        result = false;
        return false;
    }

    static bool IsSafeFalse(FVal value) =>
        (value.Kind == FKind.Bool && value.Json && value.Text == "false") ||
        (value.Kind == FKind.String && !value.Json && !value.Quoted && value.Text == "false");

    static IReadOnlyList<ImportRow> ParseJson(string text, IReadOnlyList<PersonalNode> baseline)
    {
        JsonDocument doc;
        try
        {
            doc = JsonDocument.Parse(text, new JsonDocumentOptions
            {
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow,
                MaxDepth = 16
            });
        }
        catch (JsonException)
        {
            return Global("syntax");
        }
        using (doc)
        {
            try
            {
                var root = doc.RootElement;
                if (root.ValueKind != JsonValueKind.Object) return Global("syntax");
                var top = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
                bool unknownTop = false;
                foreach (var prop in root.EnumerateObject())
                {
                    if (!top.TryAdd(prop.Name, prop.Value))
                        return Global("duplicate");
                    if (prop.Name != "version" && prop.Name != "nodes") unknownTop = true;
                }
                if (unknownTop) return Global("unsupported");
                if (!top.TryGetValue("version", out var version)) return Global("missing");
                if (version.ValueKind != JsonValueKind.Number || version.GetRawText() != "1")
                    return Global("unsupported");
                if (!top.TryGetValue("nodes", out var nodes)) return Global("missing");
                if (nodes.ValueKind != JsonValueKind.Array) return Global("invalid");
                int count = nodes.GetArrayLength();
                if (count > MaxRows) return Global("overflow");
                var rows = new List<ImportRow>(count);
                var state = new ImportState(baseline);
                int index = 0;
                foreach (var item in nodes.EnumerateArray())
                {
                    rows.Add(ParseJsonNode(index, item, state));
                    index++;
                }
                return rows;
            }
            catch (InvalidOperationException)
            {
                return Global("syntax");
            }
        }
    }

    static ImportRow ParseJsonNode(int index, JsonElement item, ImportState state)
    {
        if (item.ValueKind != JsonValueKind.Object)
            return new ImportRow(index, null, "invalid", false);
        var fields = new Dictionary<string, FVal>(StringComparer.Ordinal);
        bool duplicate = false;
        foreach (var prop in item.EnumerateObject())
        {
            FVal value = ToJsonField(prop.Value);
            if (!fields.TryAdd(prop.Name, value)) duplicate = true;
        }
        if (duplicate) return new ImportRow(index, null, "duplicate", false);
        return BuildRow(index, fields, state);
    }

    static FVal ToJsonField(JsonElement element)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.String:
                {
                    string? s;
                    try { s = element.GetString(); }
                    catch (InvalidOperationException) { return ComplexVal; }
                    if (s is null || !WellFormed(s)) return ComplexVal;
                    return new FVal(FKind.String, s, true, true);
                }
            case JsonValueKind.Number:
                return new FVal(FKind.Number, element.GetRawText(), false, true);
            case JsonValueKind.True:
                return new FVal(FKind.Bool, "true", false, true);
            case JsonValueKind.False:
                return new FVal(FKind.Bool, "false", false, true);
            case JsonValueKind.Null:
                return new FVal(FKind.Null, "", false, true);
            default:
                return ComplexVal;
        }
    }

    static List<YLine>? SplitYaml(string text)
    {
        var normalized = text.Replace("\r\n", "\n").Replace('\r', '\n');
        var rawLines = normalized.Split('\n');
        var lines = new List<YLine>(rawLines.Length);
        foreach (var raw in rawLines)
        {
            int indent = 0;
            while (indent < raw.Length && raw[indent] == ' ') indent++;
            if (indent < raw.Length && raw[indent] == '\t') return null;
            string content = raw[indent..];
            bool blank = content.Length == 0;
            bool comment = !blank && content[0] == '#';
            lines.Add(new YLine(indent, content, blank, comment));
        }
        return lines;
    }

    static IReadOnlyList<ImportRow> ParseYaml(string text, IReadOnlyList<PersonalNode> baseline)
    {
        var lines = SplitYaml(text);
        if (lines is null) return Global("syntax");
        var seenKeys = new HashSet<string>(StringComparer.Ordinal);
        bool proxiesSeen = false, documentStarted = false, documentEnded = false;
        IReadOnlyList<ImportRow>? result = null;
        int i = 0;
        while (i < lines.Count)
        {
            var line = lines[i];
            if (line.Blank || line.CommentOnly) { i++; continue; }
            if (documentEnded) return Global("syntax");
            if (line.Indent != 0) return Global("syntax");
            var c = line.Content;
            if (IsMarker(c, "---"))
            {
                if (documentStarted || seenKeys.Count != 0) return Global("syntax");
                documentStarted = true;
                i++;
                continue;
            }
            if (IsMarker(c, "..."))
            {
                documentEnded = true;
                i++;
                continue;
            }
            if (!TryParseTopKey(c, out var key, out var rest)) return Global("syntax");
            if (!seenKeys.Add(key)) return Global("duplicate");
            var restTrim = rest.Trim();
            if (key != "proxies" && restTrim.Length > 0 &&
                (restTrim[0] is '&' or '*' or '!'))
                return Global("syntax");
            if (key != "proxies" && HasReferenceIndicator(rest))
                return Global("syntax");
            if (key == "proxies")
            {
                proxiesSeen = true;
                if (HasReferenceIndicator(rest)) return Global("syntax");
                if (restTrim.Length > 0 && !restTrim.StartsWith('#'))
                {
                    if (restTrim[0] is '|' or '>') return Global("syntax");
                    if (restTrim[0] != '[') return Global("invalid");
                    var parsed = ParseInlineProxiesFlow(restTrim, baseline);
                    if (parsed is null) return Global("syntax");
                    result = parsed;
                    i++;
                    continue;
                }
                i++;
                var block = ParseProxiesBlock(lines, ref i, baseline);
                var blockError = block.Error;
                if (blockError is not null) return Global(blockError);
                result = block.Rows;
                continue;
            }
            i++;
            int scalarIndent = IsBlockScalarHeader(restTrim) ? line.Indent : -1;
            while (i < lines.Count)
            {
                var n = lines[i];
                if (n.Blank || n.CommentOnly) { i++; continue; }
                if (n.Indent == 0 && !IsSequenceItem(n.Content)) break;
                if (scalarIndent >= 0)
                {
                    if (n.Indent > scalarIndent) { i++; continue; }
                    scalarIndent = -1;
                }
                if (HasReferenceIndicator(n.Content)) return Global("syntax");
                if (IsBlockScalarStart(n.Content)) scalarIndent = n.Indent;
                i++;
            }
        }
        if (!proxiesSeen) return Global("missing");
        return result ?? Array.Empty<ImportRow>();
    }

    static bool IsMarker(string content, string marker)
    {
        if (!content.StartsWith(marker, StringComparison.Ordinal)) return false;
        if (content.Length == marker.Length) return true;
        char next = content[marker.Length];
        if (next != ' ' && next != '\t') return false;
        var rest = content[marker.Length..].TrimStart(' ', '\t');
        return rest.Length == 0 || rest[0] == '#';
    }

    static bool IsBlockScalarStart(string content)
    {
        string s = content;
        if (s.StartsWith("- ", StringComparison.Ordinal))
        {
            s = s[2..].TrimStart(' ', '\t');
        }
        else
        {
            int colon = s.IndexOf(':');
            if (colon < 0 || colon + 1 >= s.Length) return false;
            if (s[colon + 1] != ' ' && s[colon + 1] != '\t') return false;
            s = s[(colon + 1)..].TrimStart(' ', '\t');
        }
        if (s.Length == 0 || (s[0] != '|' && s[0] != '>')) return false;
        int j = 1;
        while (j < s.Length && (s[j] is '+' or '-' || char.IsAsciiDigit(s[j]))) j++;
        if (j >= s.Length) return true;
        return s[j] == ' ' || s[j] == '\t' || s[j] == '#';
    }

    static bool IsBlockScalarHeader(string restTrim)
    {
        if (restTrim.Length == 0 || (restTrim[0] != '|' && restTrim[0] != '>')) return false;
        int j = 1;
        while (j < restTrim.Length && (restTrim[j] is '+' or '-' || char.IsAsciiDigit(restTrim[j]))) j++;
        if (j >= restTrim.Length) return true;
        return restTrim[j] == ' ' || restTrim[j] == '\t' || restTrim[j] == '#';
    }

    static bool HasReferenceIndicator(string s)
    {
        char quote = '\0';
        int flow = 0;
        for (int i = 0; i < s.Length; i++)
        {
            char c = s[i];
            if (quote != '\0')
            {
                if (quote == '\'')
                {
                    if (c == '\'')
                    {
                        if (i + 1 < s.Length && s[i + 1] == '\'') { i++; continue; }
                        quote = '\0';
                    }
                }
                else
                {
                    if (c == '\\') { i++; continue; }
                    if (c == '"') quote = '\0';
                }
                continue;
            }
            if (c is '\'' or '"') { quote = c; continue; }
            if (c == '#' && (i == 0 || s[i - 1] == ' ' || s[i - 1] == '\t')) break;
            if (c is '[' or '{') { flow++; continue; }
            if (c is ']' or '}') { if (flow > 0) flow--; continue; }
            if (c is '&' or '*' or '!')
            {
                if (!AtNodeStart(s, i, flow > 0)) continue;
                if (c == '!') return true;
                if (i + 1 < s.Length && s[i + 1] != ' ' && s[i + 1] != '\t' &&
                    s[i + 1] != ',' && s[i + 1] != ']' && s[i + 1] != '}')
                    return true;
            }
        }
        return false;
    }

    static bool AtNodeStart(string s, int i, bool flow)
    {
        if (i == 0) return true;
        char prev = s[i - 1];
        if (prev is '[' or '{' or ':') return true;
        if (flow && prev == ',') return true;
        if (prev is not (' ' or '\t')) return false;
        int j = i - 1;
        while (j >= 0 && (s[j] == ' ' || s[j] == '\t')) j--;
        if (j < 0) return true;
        if (s[j] is '-' or ':' or '[' or '{') return true;
        return flow && s[j] == ',';
    }

    static bool TryParseTopKey(string content, out string key, out string rest)
    {
        key = "";
        rest = "";
        int colon = -1;
        for (int p = 0; p < content.Length; p++)
        {
            char ch = content[p];
            if (ch == ':')
            {
                if (p + 1 < content.Length && content[p + 1] != ' ' && content[p + 1] != '\t')
                    return false;
                colon = p;
                break;
            }
            if (!(char.IsAsciiLetterOrDigit(ch) || ch is '_' or '-' or '.')) return false;
        }
        if (colon <= 0) return false;
        key = content[..colon];
        rest = content[(colon + 1)..];
        return true;
    }

    static (List<ImportRow>? Rows, string? Error) ParseProxiesBlock(
        List<YLine> lines, ref int i, IReadOnlyList<PersonalNode> baseline)
    {
        int start = i;
        while (start < lines.Count && (lines[start].Blank || lines[start].CommentOnly)) start++;
        if (start >= lines.Count)
        {
            i = start;
            return (new List<ImportRow>(), null);
        }
        var first = lines[start];
        if (first.Indent == 0 && !IsSequenceItem(first.Content))
        {
            i = start;
            return (new List<ImportRow>(), null);
        }
        if (!IsSequenceItem(first.Content)) return (null, "syntax");
        int listIndent = first.Indent;
        var rawItems = new List<YamlItem>();
        YamlItem? current = null;
        int p = start;
        while (p < lines.Count)
        {
            var ln = lines[p];
            if (ln.Blank || ln.CommentOnly) { p++; continue; }
            if (ln.Indent < listIndent)
            {
                if (ln.Indent == 0) break;
                return (null, "syntax");
            }
            if (ln.Indent == listIndent)
            {
                if (IsSequenceItem(ln.Content))
                {
                    current = CreateItem(ln, listIndent);
                    rawItems.Add(current);
                    p++;
                    continue;
                }
                if (listIndent == 0) break;
                return (null, "syntax");
            }
            if (current is null) return (null, "syntax");
            current.Lines.Add(ln);
            p++;
        }
        i = p;
        if (rawItems.Count > MaxRows) return (null, "overflow");
        var rows = new List<ImportRow>(rawItems.Count);
        var state = new ImportState(baseline);
        for (int idx = 0; idx < rawItems.Count; idx++)
            rows.Add(ParseYamlItem(idx, rawItems[idx], state));
        return (rows, null);
    }

    static bool IsSequenceItem(string content) =>
        content.Length > 0 && content[0] == '-' &&
        (content.Length == 1 || content[1] == ' ');

    static YamlItem CreateItem(YLine ln, int listIndent)
    {
        string content = ln.Content;
        int j = 1;
        while (j < content.Length && content[j] == ' ') j++;
        string after = j < content.Length ? content[j..] : "";
        if (after.StartsWith('#')) after = "";
        int firstIndent = after.Length > 0 ? listIndent + j : -1;
        return new YamlItem { FirstContent = after, FirstIndent = firstIndent };
    }

    static ImportRow ParseYamlItem(int index, YamlItem item, ImportState state)
    {
        var fields = new Dictionary<string, FVal>(StringComparer.Ordinal);
        bool duplicate = false;
        string? rowError = null;
        string first = item.FirstContent;
        int mappingIndent = item.FirstIndent;
        string key;
        FVal val;
        string err;

        if (first.Length > 0 && first[0] == '{')
        {
            if (item.Lines.Count > 0) return new ImportRow(index, null, "syntax", false);
            if (!TryParseFlowMapping(first, 0, out var flowFields, out int next, out string flowError))
                return new ImportRow(index, null, "syntax", false);
            if (!CheckTrailingComment(first, next))
                return new ImportRow(index, null, "syntax", false);
            if (flowError == "duplicate")
                return new ImportRow(index, null, "duplicate", false);
            if (flowError.Length != 0)
                return new ImportRow(index, null, "syntax", false);
            return BuildRow(index, flowFields, state);
        }

        if (first.Length > 0)
        {
            if (IsInvalidEntryStart(first))
            {
                rowError = "syntax";
            }
            else if (TryParseBlockEntry(first, out key, out val, out err))
            {
                if (!fields.TryAdd(key, val)) duplicate = true;
            }
            else
            {
                rowError ??= ClassifyEntryError(key, err);
            }
        }

        string? pendingKey = first.Length > 0 ? TryPeekKey(first) : null;
        foreach (var ln in item.Lines)
        {
            string content = ln.Content;
            if (mappingIndent < 0)
            {
                mappingIndent = ln.Indent;
                pendingKey = null;
            }
            if (ln.Indent != mappingIndent)
            {
                if (ln.Indent > mappingIndent)
                {
                    if (HasReferenceIndicator(content))
                        rowError ??= "syntax";
                    else
                        rowError ??= ClassifyNestedKey(pendingKey);
                    continue;
                }
                rowError ??= "syntax";
                continue;
            }
            if (content.Length == 0) continue;
            if (IsInvalidEntryStart(content))
            {
                rowError ??= "syntax";
                pendingKey = null;
                continue;
            }
            if (TryParseBlockEntry(content, out key, out val, out err))
            {
                if (!fields.TryAdd(key, val)) duplicate = true;
                pendingKey = key;
            }
            else
            {
                rowError ??= ClassifyEntryError(key, err);
                pendingKey = key.Length > 0 ? key : null;
            }
        }

        if (rowError is not null) return new ImportRow(index, null, rowError, false);
        if (duplicate) return new ImportRow(index, null, "duplicate", false);
        return BuildRow(index, fields, state);
    }

    static string? TryPeekKey(string content)
    {
        if (content.Length == 0 || !IsKeyChar(content[0])) return null;
        int p = 0;
        while (p < content.Length && IsKeyChar(content[p])) p++;
        if (p >= content.Length || content[p] != ':') return null;
        return content[..p];
    }

    static string ClassifyEntryError(string key, string err)
    {
        if (err == "reference") return "syntax";
        if (key.Length > 0)
        {
            if (TrustFields.Contains(key) || key == "skip-cert-verify") return "trust";
            if (!AllowedFields.Contains(key)&&!TransportProfile.Fields.Contains(key)) return "unsupported";
        }
        return err.Length == 0 ? "syntax" : err;
    }

    static string ClassifyNestedKey(string? key)
    {
        if (key is null) return "syntax";
        if (TrustFields.Contains(key)) return "trust";
        if (!AllowedFields.Contains(key)&&!TransportProfile.Fields.Contains(key)) return "unsupported";
        return "syntax";
    }

    static bool IsInvalidEntryStart(string content)
    {
        char c = content[0];
        if (c is '{' or '[' or ']' or '}' or '&' or '*' or '!' or '|' or '>' or '\'' or '"' or '?' or ',')
            return true;
        if (c == '-' && (content.Length == 1 || content[1] == ' ')) return true;
        return false;
    }

    static bool TryParseBlockEntry(string content, out string key, out FVal value, out string error)
    {
        key = "";
        value = NullVal;
        error = "";
        int p = 0;
        while (p < content.Length && IsKeyChar(content[p])) p++;
        if (p == 0) { error = "syntax"; return false; }
        if (p >= content.Length || content[p] != ':') { error = "syntax"; return false; }
        key = content[..p];
        if (p + 1 < content.Length && content[p + 1] != ' ' && content[p + 1] != '\t')
        {
            error = "syntax";
            return false;
        }
        string rest = content[(p + 1)..];
        return TryParseBlockValue(rest, out value, out error);
    }

    static bool TryParseBlockValue(string rest, out FVal value, out string error)
    {
        value = NullVal;
        error = "";
        int p = 0;
        while (p < rest.Length && (rest[p] == ' ' || rest[p] == '\t')) p++;
        if (p >= rest.Length) { value = NullVal; return true; }
        char ch = rest[p];
        if (ch == '#') { value = NullVal; return true; }
        if (ch is '&' or '*' or '!')
        {
            error = "reference";
            return false;
        }
        if (ch is '{' or '[' or '|' or '>')
        {
            error = "syntax";
            return false;
        }
        if (ch is '\'' or '"')
        {
            if (!TryParseQuoted(rest, ref p, out string text, out error)) return false;
            if (!CheckTrailingComment(rest, p)) { error = "syntax"; return false; }
            value = new FVal(FKind.String, text, true, false);
            return true;
        }
        int start = p;
        bool colonSpace = false;
        bool reference = false;
        int j = p;
        while (j < rest.Length)
        {
            char c = rest[j];
            if (c == '#' && (j == start || rest[j - 1] == ' ' || rest[j - 1] == '\t')) break;
            if ((c is '&' or '*' or '!') && (j == start || rest[j - 1] == ' ' || rest[j - 1] == '\t'))
                reference = true;
            if (c == ':' && j + 1 < rest.Length && (rest[j + 1] == ' ' || rest[j + 1] == '\t'))
                colonSpace = true;
            j++;
        }
        string raw = rest[start..j].TrimEnd(' ', '\t');
        if (reference) { error = "reference"; return false; }
        if (colonSpace) { error = "syntax"; return false; }
        if (raw.Length == 0) { value = NullVal; return true; }
        if (raw[^1] == ':') { error = "syntax"; return false; }
        if (IsReservedPlainStart(raw)) { error = "syntax"; return false; }
        if (raw is "null" or "Null" or "NULL" or "~") { value = NullVal; return true; }
        value = new FVal(FKind.String, raw, false, false);
        return true;
    }

    static bool TryParseQuoted(string s, ref int pos, out string text, out string error)
    {
        text = "";
        error = "";
        char quote = s[pos];
        pos++;
        var sb = new StringBuilder();
        if (quote == '\'')
        {
            while (pos < s.Length)
            {
                char c = s[pos++];
                if (c == '\'')
                {
                    if (pos < s.Length && s[pos] == '\'')
                    {
                        sb.Append('\'');
                        pos++;
                        continue;
                    }
                    text = sb.ToString();
                    return true;
                }
                if (c < 0x20 || c == '\u007F') { error = "syntax"; return false; }
                sb.Append(c);
            }
            error = "syntax";
            return false;
        }
        while (pos < s.Length)
        {
            char c = s[pos++];
            if (c == '"') { text = sb.ToString(); return true; }
            if (c < 0x20 || c == '\u007F') { error = "syntax"; return false; }
            if (c != '\\') { sb.Append(c); continue; }
            if (pos >= s.Length) { error = "syntax"; return false; }
            char esc = s[pos++];
            switch (esc)
            {
                case '"': sb.Append('"'); break;
                case '\\': sb.Append('\\'); break;
                case '/': sb.Append('/'); break;
                case 'b': sb.Append('\b'); break;
                case 'f': sb.Append('\f'); break;
                case 'n': sb.Append('\n'); break;
                case 'r': sb.Append('\r'); break;
                case 't': sb.Append('\t'); break;
                case '0': sb.Append('\0'); break;
                case 'a': sb.Append('\a'); break;
                case 'v': sb.Append('\v'); break;
                case 'e': sb.Append('\u001B'); break;
                case 'x':
                    if (!TryReadHex(s, ref pos, 2, out int x)) { error = "syntax"; return false; }
                    sb.Append((char)x);
                    break;
                case 'u':
                    if (!TryReadHex(s, ref pos, 4, out int u)) { error = "syntax"; return false; }
                    if (u is >= 0xD800 and <= 0xDBFF)
                    {
                        if (pos + 1 >= s.Length || s[pos] != '\\' || s[pos + 1] != 'u')
                        {
                            error = "syntax";
                            return false;
                        }
                        pos += 2;
                        if (!TryReadHex(s, ref pos, 4, out int low)) { error = "syntax"; return false; }
                        if (low is < 0xDC00 or > 0xDFFF) { error = "syntax"; return false; }
                        sb.Append((char)u);
                        sb.Append((char)low);
                    }
                    else if (u is >= 0xDC00 and <= 0xDFFF)
                    {
                        error = "syntax";
                        return false;
                    }
                    else
                    {
                        sb.Append((char)u);
                    }
                    break;
                case 'U':
                    if (!TryReadHex(s, ref pos, 8, out int big)) { error = "syntax"; return false; }
                    if (big < 0 || big > 0x10FFFF || (big >= 0xD800 && big <= 0xDFFF))
                    {
                        error = "syntax";
                        return false;
                    }
                    sb.Append(char.ConvertFromUtf32(big));
                    break;
                default:
                    error = "syntax";
                    return false;
            }
        }
        error = "syntax";
        return false;
    }

    static bool TryReadHex(string s, ref int pos, int count, out int value)
    {
        value = 0;
        if (pos + count > s.Length) return false;
        long acc = 0;
        for (int i = 0; i < count; i++)
        {
            char c = s[pos + i];
            int d = c switch
            {
                >= '0' and <= '9' => c - '0',
                >= 'a' and <= 'f' => c - 'a' + 10,
                >= 'A' and <= 'F' => c - 'A' + 10,
                _ => -1
            };
            if (d < 0) return false;
            acc = (acc << 4) | (long)d;
        }
        if (acc > int.MaxValue) return false;
        value = (int)acc;
        pos += count;
        return true;
    }

    static bool CheckTrailingComment(string s, int pos)
    {
        bool sawSpace = false;
        while (pos < s.Length && (s[pos] == ' ' || s[pos] == '\t'))
        {
            pos++;
            sawSpace = true;
        }
        if (pos >= s.Length) return true;
        return s[pos] == '#' && sawSpace;
    }

    static bool TryParseFlowMapping(string s, int start, out Dictionary<string, FVal> fields,
        out int next, out string error)
    {
        fields = new Dictionary<string, FVal>(StringComparer.Ordinal);
        next = -1;
        error = "";
        int p = start;
        if (p >= s.Length || s[p] != '{') { error = "syntax"; return false; }
        p++;
        SkipWs(s, ref p);
        if (p < s.Length && s[p] == '}')
        {
            p++;
            next = p;
            return true;
        }
        bool duplicate = false;
        while (true)
        {
            SkipWs(s, ref p);
            if (p >= s.Length) { error = "syntax"; return false; }
            char first = s[p];
            if (first is '&' or '*' or '!' or '?' or '-' or '{' or '[' or ']' or '}' or ',' or '\'' or '"')
            {
                error = "syntax";
                return false;
            }
            int keyStart = p;
            while (p < s.Length && IsKeyChar(s[p])) p++;
            if (p == keyStart) { error = "syntax"; return false; }
            string key = s[keyStart..p];
            SkipWs(s, ref p);
            if (p >= s.Length || s[p] != ':') { error = "syntax"; return false; }
            p++;
            if (p < s.Length && s[p] != ' ' && s[p] != '\t' && s[p] != ',' && s[p] != '}')
            {
                error = "syntax";
                return false;
            }
            SkipWs(s, ref p);
            if (p >= s.Length) { error = "syntax"; return false; }
            FVal value;
            char ch = s[p];
            if (ch == ',' || ch == '}')
            {
                value = NullVal;
            }
            else if (ch is '&' or '*' or '!' or '|' or '>' or ':')
            {
                error = "syntax";
                return false;
            }
            else if (ch is '{' or '[')
            {
                if (!SkipComplex(s, ref p, out error)) return false;
                value = ComplexVal;
            }
            else if (ch is '\'' or '"')
            {
                if (!TryParseQuoted(s, ref p, out string text, out error)) return false;
                value = new FVal(FKind.String, text, true, false);
            }
            else
            {
                int valueStart = p;
                bool colonSpace = false;
                while (p < s.Length)
                {
                    char c = s[p];
                    if (c is ',' or '}' or ']') break;
                    if (c is '{' or '[') { error = "syntax"; return false; }
                    if (c is '&' or '*' or '!')
                    {
                        if (p == valueStart || s[p - 1] == ' ' || s[p - 1] == '\t')
                        {
                            error = "syntax";
                            return false;
                        }
                    }
                    if (c == '#')
                    {
                        if (p == valueStart || s[p - 1] == ' ' || s[p - 1] == '\t')
                        {
                            error = "syntax";
                            return false;
                        }
                    }
                    if (c == ':' && p + 1 < s.Length &&
                        (s[p + 1] == ' ' || s[p + 1] == '\t' || s[p + 1] == ',' || s[p + 1] == '}'))
                    {
                        colonSpace = true;
                    }
                    p++;
                }
                string raw = s[valueStart..p].TrimEnd(' ', '\t');
                if (colonSpace) { error = "syntax"; return false; }
                if (raw.Length == 0) value = NullVal;
                else if (raw[^1] == ':') { error = "syntax"; return false; }
                else if (IsReservedPlainStart(raw)) { error = "syntax"; return false; }
                else if (raw is "null" or "Null" or "NULL" or "~") value = NullVal;
                else value = new FVal(FKind.String, raw, false, false);
            }
            if (!fields.TryAdd(key, value)) duplicate = true;
            SkipWs(s, ref p);
            if (p >= s.Length) { error = "syntax"; return false; }
            char sep = s[p];
            if (sep == ',')
            {
                p++;
                SkipWs(s, ref p);
                if (p < s.Length && s[p] == '}') { error = "syntax"; return false; }
                continue;
            }
            if (sep == '}')
            {
                p++;
                next = p;
                if (duplicate) error = "duplicate";
                return true;
            }
            error = "syntax";
            return false;
        }
    }

    static bool SkipComplex(string s, ref int p, out string error)
    {
        error = "";
        if (p >= s.Length || (s[p] != '{' && s[p] != '[')) { error = "syntax"; return false; }
        var stack = new Stack<char>();
        while (p < s.Length)
        {
            char c = s[p];
            if (c == '\'' || c == '"')
            {
                if (!TryParseQuoted(s, ref p, out _, out error)) return false;
                continue;
            }
            if (c == '{' || c == '[')
            {
                stack.Push(c);
                if (stack.Count > 8) { error = "syntax"; return false; }
                p++;
                continue;
            }
            if (c == '}' || c == ']')
            {
                if (stack.Count == 0) { error = "syntax"; return false; }
                char open = stack.Pop();
                if ((open == '{' && c != '}') || (open == '[' && c != ']'))
                {
                    error = "syntax";
                    return false;
                }
                p++;
                if (stack.Count == 0) return true;
                continue;
            }
            if (c is '&' or '*' or '!')
            {
                if (p == 0 || s[p - 1] is ' ' or '\t' or '{' or '[' or ',' or ':')
                {
                    error = "syntax";
                    return false;
                }
            }
            if (c == '#' && (p == 0 || s[p - 1] is ' ' or '\t'))
            {
                error = "syntax";
                return false;
            }
            p++;
        }
        error = "syntax";
        return false;
    }

    static IReadOnlyList<ImportRow>? ParseInlineProxiesFlow(string s, IReadOnlyList<PersonalNode> baseline)
    {
        int p = 0;
        if (s.Length == 0 || s[0] != '[') return null;
        p++;
        SkipWs(s, ref p);
        var rows = new List<ImportRow>();
        var state = new ImportState(baseline);
        if (p < s.Length && s[p] == ']')
        {
            p++;
            if (!CheckTrailingComment(s, p)) return null;
            return rows;
        }
        int index = 0;
        while (true)
        {
            SkipWs(s, ref p);
            if (p >= s.Length || s[p] != '{') return null;
            if (index >= MaxRows) return Global("overflow");
            if (!TryParseFlowMapping(s, p, out var fields, out int next, out string error))
                return null;
            if (error == "duplicate")
                rows.Add(new ImportRow(index, null, "duplicate", false));
            else if (error.Length != 0)
                return null;
            else
                rows.Add(BuildRow(index, fields, state));
            index++;
            p = next;
            SkipWs(s, ref p);
            if (p >= s.Length) return null;
            if (s[p] == ',')
            {
                p++;
                SkipWs(s, ref p);
                if (p < s.Length && s[p] == ']') return null;
                continue;
            }
            if (s[p] == ']')
            {
                p++;
                if (!CheckTrailingComment(s, p)) return null;
                return rows;
            }
            return null;
        }
    }

    static bool IsKeyChar(char c) => char.IsAsciiLetterOrDigit(c) || c is '_' or '-';

    static bool IsReservedPlainStart(string raw)
    {
        char c = raw[0];
        if (c is '&' or '*' or '!' or '|' or '>' or '{' or '[' or ']' or '}' or ',' or '#' or '%' or '@'
            or '`' or '\'' or '"' or ':')
            return true;
        if (raw.Length >= 2 && (c is '-' or '?') && raw[1] == ' ') return true;
        return false;
    }

    static void SkipWs(string s, ref int p)
    {
        while (p < s.Length && (s[p] == ' ' || s[p] == '\t')) p++;
    }
}
