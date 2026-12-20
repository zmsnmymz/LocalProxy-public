using System.Text.Encodings.Web;
using System.Text.Json;

namespace DshProxy.Cli;

// Stdio MCP JSON-RPC 2.0 codec. One UTF-8 JSON message per line; stdout carries protocol messages only.
internal static class McpCodec
{
    static bool negotiatedSession,ready;
    const int MaxLineBytes = 64 * 1024;
    const string LatestProtocol = "2025-11-25";
    static readonly string[] SupportedProtocols = ["2025-06-18", "2025-03-26", "2024-11-05", "2025-11-25"];

    static readonly JsonDocumentOptions ParseOptions = new()
    {
        AllowDuplicateProperties=false,
        AllowTrailingCommas = false,
        CommentHandling = JsonCommentHandling.Disallow,
        MaxDepth = 64
    };

    static readonly JsonWriterOptions WriterOptions = new()
    {
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        Indented = false
    };

    internal static async Task<int> Serve(string toolsJson, Func<string, string, Task<string>> invoke)
    {
        negotiatedSession=ready=false;
        if (invoke is null) return 2;
        if (!TryLoadTools(toolsJson, out JsonElement[] tools, out HashSet<string> names)) return 2;

        Stream input;
        Stream output;
        try
        {
            input = Console.OpenStandardInput();
            output = Console.OpenStandardOutput();
        }
        catch
        {
            return 1;
        }

        byte[] line = new byte[MaxLineBytes + 1];
        byte[] buffer = new byte[8 * 1024];
        int length = 0;
        bool overlong = false;
        try
        {
            while (true)
            {
                int read = await input.ReadAsync(buffer.AsMemory(0, buffer.Length));
                if (read == 0)
                {
                    if (!overlong)
                    {
                        int count = length;
                        if (count > 0 && line[count - 1] == (byte)'\r') count--;
                        await HandleLineAsync(output, line.AsMemory(0, count), tools, names, invoke);
                    }
                    break;
                }

                for (int i = 0; i < read; i++)
                {
                    byte b = buffer[i];
                    if (b == (byte)'\n')
                    {
                        if (!overlong)
                        {
                            int count = length;
                            if (count > 0 && line[count - 1] == (byte)'\r') count--;
                            await HandleLineAsync(output, line.AsMemory(0, count), tools, names, invoke);
                        }
                        length = 0;
                        overlong = false;
                    }
                    else if (!overlong)
                    {
                        if (length < line.Length) line[length++] = b;
                        else overlong = true;
                    }
                }
            }
        }
        catch
        {
            return 1;
        }
        return 0;
    }

    static async Task HandleLineAsync(Stream output, ReadOnlyMemory<byte> raw, JsonElement[] tools,
        HashSet<string> names, Func<string, string, Task<string>> invoke)
    {
        if (raw.Length == 0 || raw.Length > MaxLineBytes) return;
        if (HasBom(raw)) raw = raw.Slice(3);
        if (raw.Length == 0 || IsBlank(raw)) return;
        await ProcessLineAsync(output, raw, tools, names, invoke);
    }

    static async Task ProcessLineAsync(Stream output, ReadOnlyMemory<byte> line, JsonElement[] tools,
        HashSet<string> names, Func<string, string, Task<string>> invoke)
    {
        JsonDocument doc;
        try
        {
            doc = JsonDocument.Parse(line, ParseOptions);
        }
        catch (Exception)
        {
            // Malformed or non-UTF-8 input is answered generically and never echoed.
            await WriteErrorAsync(output, null, -32700, "Parse error");
            return;
        }

        using (doc)
        {
            JsonElement root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                await WriteErrorAsync(output, null, -32600, "Invalid request");
                return;
            }

            bool hasId = root.TryGetProperty("id", out JsonElement idEl);
            JsonElement? responseId = null;
            if (hasId && idEl.ValueKind is JsonValueKind.String or JsonValueKind.Number or JsonValueKind.Null)
                responseId = idEl;

            if (HasDuplicateKeysImmediate(root) || (hasId && responseId is null))
            {
                await WriteErrorAsync(output, null, -32600, "Invalid request");
                return;
            }

            if (!root.TryGetProperty("jsonrpc", out JsonElement versionEl) ||
                versionEl.ValueKind != JsonValueKind.String ||
                !string.Equals(versionEl.GetString(), "2.0", StringComparison.Ordinal) ||
                !root.TryGetProperty("method", out JsonElement methodEl) ||
                methodEl.ValueKind != JsonValueKind.String)
            {
                await WriteErrorAsync(output, responseId, -32600, "Invalid request");
                return;
            }

            // A structurally valid message without an id is a notification and never gets a response.
            if(!hasId){
                if(negotiatedSession && methodEl.GetString()=="notifications/initialized")ready=true;
                return;
            }
            if((!ready && methodEl.GetString() is "tools/call" or "tools/list") ||
               (negotiatedSession && methodEl.GetString()=="initialize")){
                await WriteErrorAsync(output,responseId,-32600,"Invalid session state");return;
            }

            JsonElement id = responseId!.Value;
            string method = methodEl.GetString() ?? "";
            bool hasParams = root.TryGetProperty("params", out JsonElement paramsEl);

            switch (method)
            {
                case "ping":
                    await WriteResultAsync(output, id, writer =>
                    {
                        writer.WriteStartObject();
                        writer.WriteEndObject();
                    });
                    return;

                case "initialize":
                {
                    if (!hasParams || paramsEl.ValueKind != JsonValueKind.Object || HasDuplicateKeysImmediate(paramsEl))
                    {
                        await WriteErrorAsync(output, id, -32602, "Invalid params");
                        return;
                    }
                    if (!paramsEl.TryGetProperty("protocolVersion", out JsonElement versionParam) ||
                        versionParam.ValueKind != JsonValueKind.String)
                    {
                        await WriteErrorAsync(output, id, -32602, "Invalid params");
                        return;
                    }
                    string requested = versionParam.GetString() ?? "";
                    negotiatedSession=true;
                    string negotiated = IsSupportedProtocol(requested) ? requested : LatestProtocol;
                    await WriteResultAsync(output, id, writer =>
                    {
                        writer.WriteStartObject();
                        writer.WriteString("protocolVersion", negotiated);
                        writer.WritePropertyName("capabilities");
                        writer.WriteStartObject();
                        writer.WritePropertyName("tools");
                        writer.WriteStartObject();
                        writer.WriteBoolean("listChanged", false);
                        writer.WriteEndObject();
                        writer.WriteEndObject();
                        writer.WritePropertyName("serverInfo");
                        writer.WriteStartObject();
                        writer.WriteString("name", "DshProxy");
                        writer.WriteString("version", "0.15.0");
                        writer.WriteEndObject();
                        writer.WriteEndObject();
                    });
                    return;
                }

                case "tools/list":
                {
                    if (hasParams && (paramsEl.ValueKind != JsonValueKind.Object || HasDuplicateKeysImmediate(paramsEl)))
                    {
                        await WriteErrorAsync(output, id, -32602, "Invalid params");
                        return;
                    }
                    await WriteResultAsync(output, id, writer =>
                    {
                        writer.WriteStartObject();
                        writer.WritePropertyName("tools");
                        writer.WriteStartArray();
                        foreach (JsonElement tool in tools) tool.WriteTo(writer);
                        writer.WriteEndArray();
                        writer.WriteEndObject();
                    });
                    return;
                }

                case "tools/call":
                {
                    if (!hasParams || paramsEl.ValueKind != JsonValueKind.Object || HasDuplicateKeysImmediate(paramsEl))
                    {
                        await WriteErrorAsync(output, id, -32602, "Invalid params");
                        return;
                    }
                    if (!paramsEl.TryGetProperty("name", out JsonElement nameEl) || nameEl.ValueKind != JsonValueKind.String)
                    {
                        await WriteErrorAsync(output, id, -32602, "Invalid params");
                        return;
                    }
                    string? toolName = nameEl.GetString();
                    if (toolName is null || toolName.Length == 0 || !names.Contains(toolName))
                    {
                        await WriteErrorAsync(output, id, -32602, "Invalid params");
                        return;
                    }

                    string argsJson;
                    if (paramsEl.TryGetProperty("arguments", out JsonElement argsEl))
                    {
                        if (argsEl.ValueKind != JsonValueKind.Object || HasDuplicateKeysDeep(argsEl))
                        {
                            await WriteErrorAsync(output, id, -32602, "Invalid params");
                            return;
                        }
                        argsJson = argsEl.GetRawText();
                    }
                    else
                    {
                        argsJson = "{}";
                    }

                    string raw;
                    try
                    {
                        raw = await invoke(toolName, argsJson);
                    }
                    catch
                    {
                        await WriteErrorAsync(output, id, -32603, "Internal error");
                        return;
                    }
                    if (raw is null)
                    {
                        await WriteErrorAsync(output, id, -32603, "Internal error");
                        return;
                    }

                    JsonDocument resultDoc;
                    try
                    {
                        resultDoc = JsonDocument.Parse(raw);
                    }
                    catch (Exception)
                    {
                        await WriteErrorAsync(output, id, -32603, "Internal error");
                        return;
                    }
                    using (resultDoc)
                    {
                        JsonElement result = resultDoc.RootElement;
                        if (result.ValueKind != JsonValueKind.Object ||
                            HasDuplicateKeysImmediate(result) ||
                            !result.TryGetProperty("ok", out JsonElement okEl) ||
                            (okEl.ValueKind != JsonValueKind.True && okEl.ValueKind != JsonValueKind.False))
                        {
                            await WriteErrorAsync(output, id, -32603, "Internal error");
                            return;
                        }
                        bool ok = okEl.GetBoolean();
                        await WriteResultAsync(output, id, writer =>
                        {
                            writer.WriteStartObject();
                            writer.WritePropertyName("content");
                            writer.WriteStartArray();
                            writer.WriteStartObject();
                            writer.WriteString("type", "text");
                            writer.WriteString("text", raw);
                            writer.WriteEndObject();
                            writer.WriteEndArray();
                            writer.WritePropertyName("structuredContent");
                            result.WriteTo(writer);
                            writer.WriteBoolean("isError", !ok);
                            writer.WriteEndObject();
                        });
                    }
                    return;
                }

                default:
                    await WriteErrorAsync(output, id, -32601, "Method not found");
                    return;
            }
        }
    }

    static bool TryLoadTools(string toolsJson, out JsonElement[] tools, out HashSet<string> names)
    {
        tools = Array.Empty<JsonElement>();
        names = new HashSet<string>(StringComparer.Ordinal);
        if (string.IsNullOrWhiteSpace(toolsJson)) return false;
        if (toolsJson[0] == '\uFEFF') toolsJson = toolsJson[1..];

        JsonDocument doc;
        try
        {
            doc = JsonDocument.Parse(toolsJson, ParseOptions);
        }
        catch (Exception)
        {
            return false;
        }

        using (doc)
        {
            if (doc.RootElement.ValueKind != JsonValueKind.Array) return false;
            List<JsonElement> list = new();
            foreach (JsonElement item in doc.RootElement.EnumerateArray())
            {
                if (item.ValueKind != JsonValueKind.Object) return false;
                if (!item.TryGetProperty("name", out JsonElement nameEl) || nameEl.ValueKind != JsonValueKind.String) return false;
                string? name = nameEl.GetString();
                if (name is null || name.Length == 0) return false;
                if (!names.Add(name)) return false;
                list.Add(item.Clone());
            }
            tools = list.ToArray();
            return true;
        }
    }

    static bool IsSupportedProtocol(string version)
    {
        foreach (string supported in SupportedProtocols)
            if (string.Equals(supported, version, StringComparison.Ordinal)) return true;
        return false;
    }

    static bool HasDuplicateKeysImmediate(JsonElement element)
    {
        if (element.ValueKind != JsonValueKind.Object) return false;
        HashSet<string> seen = new(StringComparer.Ordinal);
        foreach (JsonProperty property in element.EnumerateObject())
            if (!seen.Add(property.Name)) return true;
        return false;
    }

    static bool HasDuplicateKeysDeep(JsonElement element)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.Object:
            {
                HashSet<string> seen = new(StringComparer.Ordinal);
                foreach (JsonProperty property in element.EnumerateObject())
                {
                    if (!seen.Add(property.Name)) return true;
                    if (HasDuplicateKeysDeep(property.Value)) return true;
                }
                return false;
            }
            case JsonValueKind.Array:
                foreach (JsonElement item in element.EnumerateArray())
                    if (HasDuplicateKeysDeep(item)) return true;
                return false;
            default:
                return false;
        }
    }

    static bool IsBlank(ReadOnlyMemory<byte> line)
    {
        foreach (byte b in line.Span)
            if (b != (byte)' ' && b != (byte)'\t') return false;
        return true;
    }

    static bool HasBom(ReadOnlyMemory<byte> line) =>
        line.Length >= 3 && line.Span[0] == 0xEF && line.Span[1] == 0xBB && line.Span[2] == 0xBF;

    static async Task WriteResultAsync(Stream output, JsonElement id, Action<Utf8JsonWriter> writeResult)
    {
        using MemoryStream buffer = new();
        using (Utf8JsonWriter writer = new(buffer, WriterOptions))
        {
            writer.WriteStartObject();
            writer.WriteString("jsonrpc", "2.0");
            writer.WritePropertyName("id");
            id.WriteTo(writer);
            writer.WritePropertyName("result");
            writeResult(writer);
            writer.WriteEndObject();
        }
        buffer.WriteByte((byte)'\n');
        await output.WriteAsync(buffer.GetBuffer().AsMemory(0, (int)buffer.Length));
        await output.FlushAsync();
    }

    static async Task WriteErrorAsync(Stream output, JsonElement? id, int code, string message)
    {
        using MemoryStream buffer = new();
        using (Utf8JsonWriter writer = new(buffer, WriterOptions))
        {
            writer.WriteStartObject();
            writer.WriteString("jsonrpc", "2.0");
            writer.WritePropertyName("id");
            if (id is { } idValue) idValue.WriteTo(writer);
            else writer.WriteNullValue();
            writer.WritePropertyName("error");
            writer.WriteStartObject();
            writer.WriteNumber("code", code);
            writer.WriteString("message", message);
            writer.WriteEndObject();
            writer.WriteEndObject();
        }
        buffer.WriteByte((byte)'\n');
        await output.WriteAsync(buffer.GetBuffer().AsMemory(0, (int)buffer.Length));
        await output.FlushAsync();
    }
}
