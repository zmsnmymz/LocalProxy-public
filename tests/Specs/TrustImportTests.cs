using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using DshProxy.Core;
using Xunit;

namespace DshProxy.Specs;

public sealed class TrustImportTests
{
    static readonly string[] WindowFields =
    {
        "initial-stream-receive-window",
        "max-stream-receive-window",
        "initial-connection-receive-window",
        "max-connection-receive-window"
    };

    static string MakePin(int seed)
    {
        var bytes = SHA256.HashData(
            Encoding.UTF8.GetBytes("synthetic-pin-" + seed.ToString(CultureInfo.InvariantCulture)));
        return Convert.ToHexString(bytes);
    }

    static string Colonize(string hex)
    {
        var sb = new StringBuilder(hex.Length + 31);
        for (int i = 0; i < hex.Length; i += 2)
        {
            if (i > 0) sb.Append(':');
            sb.Append(hex, i, 2);
        }
        return sb.ToString();
    }

    static string Extra(params string[] lines) =>
        string.Concat(lines.Select(line => "    " + line + "\n"));

    static string YamlRow(string extra = "", string name = "合成节点", string server = "node.sample.org",
        string port = "443", string password = "synthetic-pass", string sni = "sni.sample.org")
    {
        return $"  - name: {name}\n" +
               $"    type: hysteria2\n" +
               $"    server: {server}\n" +
               $"    port: {port}\n" +
               $"    password: {password}\n" +
               $"    sni: {sni}\n" +
               extra;
    }

    static string YamlDoc(params string[] rows) => "proxies:\n" + string.Concat(rows);

    static string JsonNode(string extraFields = "", string name = "json-node", string server = "json.sample.org",
        int port = 443, string password = "synthetic-pass", string sni = "sni.sample.org")
    {
        var extra = string.IsNullOrEmpty(extraFields) ? "" : "," + extraFields;
        return $"{{\"name\":\"{name}\",\"server\":\"{server}\",\"port\":{port.ToString(CultureInfo.InvariantCulture)},\"password\":\"{password}\",\"sni\":\"{sni}\",\"type\":\"hysteria2\"{extra}}}";
    }

    static string JsonDoc(params string[] nodes) =>
        "{\"version\":1,\"nodes\":[" + string.Join(",", nodes) + "]}";

    static string JsonField(string name, string rawValue) => $"\"{name}\":{rawValue}";

    static string JsonStringField(string name, string value) => JsonField(name, $"\"{value}\"");

    static string JsonNumberField(string name, string value) => JsonField(name, value);

    static void AssertAccepted(ImportRow row)
    {
        Assert.Equal("ok", row.Code);
        Assert.NotNull(row.Node);
    }

    static void AssertRejected(ImportRow row)
    {
        Assert.NotEqual("ok", row.Code);
        Assert.Null(row.Node);
    }

    static IReadOnlyList<ImportRow> ParseYamlSingle(string extra) =>
        NodeFile.Parse(YamlDoc(YamlRow(extra)), Array.Empty<PersonalNode>());

    static IReadOnlyList<ImportRow> ParseJsonSingle(string nodeJson) =>
        NodeFile.Parse(JsonDoc(nodeJson), Array.Empty<PersonalNode>());

    static void AssertSingleYamlRejected(string extra)
    {
        var rows = ParseYamlSingle(extra);
        Assert.Single(rows);
        AssertRejected(rows[0]);
    }

    static void AssertSingleJsonRejected(string nodeJson)
    {
        var rows = ParseJsonSingle(nodeJson);
        Assert.Single(rows);
        AssertRejected(rows[0]);
    }

    [Fact]
    public void FingerprintYamlAccepts64HexAndNormalizesToUppercase()
    {
        var pin = MakePin(1);
        var extra = Extra(
            "fingerprint: " + pin.ToLowerInvariant(),
            "down: 65",
            "initial-stream-receive-window: 65536",
            "max-stream-receive-window: 131072",
            "initial-connection-receive-window: 262144",
            "max-connection-receive-window: 524288");
        var rows = NodeFile.Parse(
            YamlDoc(YamlRow(extra, name: "yaml-ipv4", server: "8.8.8.8", sni: "sni.sample.org")),
            Array.Empty<PersonalNode>());
        Assert.Single(rows);
        AssertAccepted(rows[0]);
        Assert.Equal(pin, rows[0].Node!.Fingerprint);
        Assert.Equal("8.8.8.8", rows[0].Node!.Server);
    }

    [Fact]
    public void FingerprintYamlAcceptsColonSeparatedHexWithObfs()
    {
        var pin = MakePin(2);
        var colon = Colonize(pin.ToLowerInvariant());
        var extra = Extra(
            "fingerprint: " + colon,
            "obfs: salamander",
            "obfs-password: synthetic-obfs",
            "skip-cert-verify: false");
        var rows = ParseYamlSingle(extra);
        Assert.Single(rows);
        AssertAccepted(rows[0]);
        Assert.Equal(pin, rows[0].Node!.Fingerprint);
        Assert.Equal("synthetic-obfs", rows[0].Node!.Obfs);
    }

    [Fact]
    public void JsonAcceptsFingerprintIpv6ObfsBandwidthAndWindows()
    {
        var pin = MakePin(3);
        var extra = string.Join(",",
            JsonStringField("fingerprint", Colonize(pin.ToLowerInvariant())),
            JsonStringField("obfs", "salamander"),
            JsonStringField("obfs-password", "synthetic-obfs"),
            JsonNumberField("down", "180"),
            JsonNumberField("initial-stream-receive-window", "65536"),
            JsonNumberField("max-stream-receive-window", "131072"),
            JsonNumberField("initial-connection-receive-window", "262144"),
            JsonNumberField("max-connection-receive-window", "524288"));
        var rows = ParseJsonSingle(JsonNode(extra, name: "json-ipv6", server: "2001:4860:4860::8888"));
        Assert.Single(rows);
        AssertAccepted(rows[0]);
        Assert.Equal(pin, rows[0].Node!.Fingerprint);
        Assert.Equal("2001:4860:4860::8888", rows[0].Node!.Server);
        Assert.Equal("synthetic-obfs", rows[0].Node!.Obfs);
    }

    [Fact]
    public void BandwidthDown65And180AcceptedInYamlAndJson()
    {
        var pin = MakePin(4);
        var yamlRows = NodeFile.Parse(YamlDoc(
                YamlRow(Extra("fingerprint: " + pin, "down: 65"),
                    name: "yaml-65", server: "8.8.8.8", sni: "sni.sample.org"),
                YamlRow(Extra("fingerprint: " + pin, "down: 180"),
                    name: "yaml-180", server: "2001:4860:4860::8844", sni: "sni2.sample.org"),
                YamlRow(Extra("fingerprint: " + pin, "down: \"65 Mbps\""),
                    name: "yaml-65-mbps", server: "node3.sample.org", sni: "sni3.sample.org")),
            Array.Empty<PersonalNode>());
        Assert.Equal(3, yamlRows.Count);
        AssertAccepted(yamlRows[0]);
        AssertAccepted(yamlRows[1]);
        AssertAccepted(yamlRows[2]);
        Assert.Equal<int?>(65, yamlRows[2].Node!.Profile.Down);

        var jsonRows = NodeFile.Parse(JsonDoc(
                JsonNode(JsonStringField("fingerprint", pin) + "," + JsonNumberField("down", "65"),
                    name: "json-65", server: "8.8.4.4"),
                JsonNode(JsonStringField("fingerprint", pin) + "," + JsonNumberField("down", "180"),
                    name: "json-180", server: "2001:4860:4860::8844"),
                JsonNode(JsonStringField("fingerprint", pin) + "," + JsonStringField("down", "65 Mbps"),
                    name: "json-65-mbps", server: "json3.sample.org")),
            Array.Empty<PersonalNode>());
        Assert.Equal(3, jsonRows.Count);
        AssertAccepted(jsonRows[0]);
        AssertAccepted(jsonRows[1]);
        AssertAccepted(jsonRows[2]);
        Assert.Equal<int?>(65, jsonRows[2].Node!.Profile.Down);
    }

    [Fact]
    public void InvalidFingerprintValuesAreRejected()
    {
        var pin = MakePin(5);
        var invalidYaml = new[]
        {
            "fingerprint: " + new string('A', 63),
            "fingerprint: " + new string('A', 65),
            "fingerprint: " + new string('A', 32),
            "fingerprint: " + new string('G', 64),
            "fingerprint: " + string.Join(":", Enumerable.Repeat("AA", 31)),
            "fingerprint: " + string.Join(":", Enumerable.Repeat("AA", 33)),
            "fingerprint: " + "AAA:" + string.Join(":", Enumerable.Repeat("AA", 31)),
            "fingerprint: " + string.Join(":", Enumerable.Repeat("GG", 32)),
            "fingerprint: \"\"",
            "fingerprint:",
            "fingerprint: null",
            "fingerprint: \"   \""
        };
        foreach (var line in invalidYaml)
            AssertSingleYamlRejected(Extra(line));

        var invalidJson = new[]
        {
            JsonStringField("fingerprint", ""),
            JsonField("fingerprint", "null"),
            JsonStringField("fingerprint", new string('A', 63)),
            JsonStringField("fingerprint", new string('G', 64)),
            JsonStringField("fingerprint", string.Join(":", Enumerable.Repeat("AA", 31))),
            JsonStringField("fingerprint", string.Join(":", Enumerable.Repeat("AA", 33))),
            JsonStringField("fingerprint", string.Join(":", Enumerable.Repeat("GG", 32))),
            JsonStringField("fingerprint", pin + ":")
        };
        foreach (var field in invalidJson)
            AssertSingleJsonRejected(JsonNode(field));
    }

    [Fact]
    public void DuplicateFingerprintKeysAreRejected()
    {
        var pin = MakePin(6);
        AssertSingleYamlRejected(Extra("fingerprint: " + pin, "fingerprint: " + pin));
        AssertSingleJsonRejected(
            "{\"name\":\"dup-json\",\"server\":\"json.sample.org\",\"port\":443," +
            "\"password\":\"synthetic-pass\",\"sni\":\"sni.sample.org\",\"type\":\"hysteria2\"," +
            "\"fingerprint\":\"" + pin + "\",\"fingerprint\":\"" + pin + "\"}");

        var flow = "proxies:\n  - {name: flow-dup, type: hysteria2, server: flow.sample.org, port: 443, " +
                   "password: synthetic-pass, sni: sni.sample.org, fingerprint: " + pin +
                   ", fingerprint: " + pin + "}\n";
        var rows = NodeFile.Parse(flow, Array.Empty<PersonalNode>());
        Assert.Single(rows);
        AssertRejected(rows[0]);
    }

    [Fact]
    public void ClientFingerprintAloneAndWithFingerprintIsRejected()
    {
        var pin = MakePin(7);
        AssertSingleYamlRejected(Extra("client-fingerprint: chrome"));
        AssertSingleYamlRejected(Extra("fingerprint: " + pin, "client-fingerprint: chrome"));
        AssertSingleJsonRejected(JsonNode(JsonStringField("client-fingerprint", "chrome")));
        AssertSingleJsonRejected(JsonNode(
            JsonStringField("fingerprint", pin) + "," + JsonStringField("client-fingerprint", "chrome")));
    }

    [Fact]
    public void SkipCertVerifyTrueOrQuotedFalseIsRejected()
    {
        var pin = MakePin(8);
        AssertSingleYamlRejected(Extra("fingerprint: " + pin, "skip-cert-verify: true"));
        AssertSingleYamlRejected(Extra("fingerprint: " + pin, "skip-cert-verify: \"false\""));
        AssertSingleJsonRejected(JsonNode(
            JsonStringField("fingerprint", pin) + "," + JsonField("skip-cert-verify", "true")));
        AssertSingleJsonRejected(JsonNode(
            JsonStringField("fingerprint", pin) + "," + JsonStringField("skip-cert-verify", "false")));

        var yamlOk = ParseYamlSingle(Extra("fingerprint: " + pin, "skip-cert-verify: false"));
        Assert.Single(yamlOk);
        AssertAccepted(yamlOk[0]);
        Assert.Equal(pin, yamlOk[0].Node!.Fingerprint);

        var jsonOk = ParseJsonSingle(JsonNode(
            JsonStringField("fingerprint", pin) + "," + JsonField("skip-cert-verify", "false")));
        Assert.Single(jsonOk);
        AssertAccepted(jsonOk[0]);
        Assert.Equal(pin, jsonOk[0].Node!.Fingerprint);
    }

    [Fact]
    public void UnknownFieldsAreRejected()
    {
        var pin = MakePin(9);
        AssertSingleYamlRejected(Extra("fingerprint: " + pin, "unknown-field: value"));
        AssertSingleJsonRejected(JsonNode(
            JsonStringField("fingerprint", pin) + "," + JsonStringField("unknown-field", "value")));
    }

    [Fact]
    public void InvalidBandwidthAndReceiveWindowValuesAreRejected()
    {
        var pin = MakePin(10);
        var downInvalid = new[]
        {
            "down: -1",
            "down: 999999999999",
            "down: 65mbps",
            "down: 65 mbps",
            "down: \"65 MBPS\"",
            "down: \"65Mbps\""
        };
        foreach (var line in downInvalid)
            AssertSingleYamlRejected(Extra("fingerprint: " + pin, line));

        var downJsonInvalid = new[]
        {
            JsonNumberField("down", "-1"),
            JsonNumberField("down", "999999999999"),
            JsonStringField("down", "65 mbps"),
            JsonStringField("down", "65 MBPS")
        };
        foreach (var field in downJsonInvalid)
            AssertSingleJsonRejected(JsonNode(JsonStringField("fingerprint", pin) + "," + field));

        AssertSingleYamlRejected(Extra(
            "fingerprint: " + pin,
            "initial-stream-receive-window: 131072",
            "max-stream-receive-window: 65536"));
        AssertSingleYamlRejected(Extra(
            "fingerprint: " + pin,
            "initial-connection-receive-window: 524288",
            "max-connection-receive-window: 262144"));
        AssertSingleJsonRejected(JsonNode(string.Join(",",
            JsonStringField("fingerprint", pin),
            JsonNumberField("initial-stream-receive-window", "131072"),
            JsonNumberField("max-stream-receive-window", "65536"))));

        foreach (var field in WindowFields)
        {
            AssertSingleYamlRejected(Extra("fingerprint: " + pin, field + ": -1"));
            AssertSingleYamlRejected(Extra("fingerprint: " + pin, field + ": 999999999999"));
            AssertSingleYamlRejected(Extra("fingerprint: " + pin, field + ": 64KB"));
            AssertSingleYamlRejected(Extra("fingerprint: " + pin, field + ": \"64 KB\""));
            AssertSingleJsonRejected(JsonNode(
                JsonStringField("fingerprint", pin) + "," + JsonNumberField(field, "-1")));
            AssertSingleJsonRejected(JsonNode(
                JsonStringField("fingerprint", pin) + "," + JsonNumberField(field, "999999999999")));
            AssertSingleJsonRejected(JsonNode(
                JsonStringField("fingerprint", pin) + "," + JsonStringField(field, "64 KB")));
        }
    }

    [Fact]
    public void SameEndpointExactDuplicateIsRejectedButDifferentDownIsRetained()
    {
        var pin = MakePin(11);
        var yamlRows = NodeFile.Parse(YamlDoc(
                YamlRow(Extra("fingerprint: " + pin, "down: 65"),
                    name: "dup-a", server: "dup.sample.org", sni: "dup.sample.org"),
                YamlRow(Extra("fingerprint: " + pin, "down: 65"),
                    name: "dup-b", server: "dup.sample.org", sni: "dup.sample.org"),
                YamlRow(Extra("fingerprint: " + pin, "down: 180"),
                    name: "dup-c", server: "dup.sample.org", sni: "dup.sample.org")),
            Array.Empty<PersonalNode>());
        Assert.Equal(3, yamlRows.Count);
        AssertAccepted(yamlRows[0]);
        AssertRejected(yamlRows[1]);
        AssertAccepted(yamlRows[2]);

        var jsonRows = NodeFile.Parse(JsonDoc(
                JsonNode(JsonStringField("fingerprint", pin) + "," + JsonNumberField("down", "65"),
                    name: "json-dup-a", server: "dup2.sample.org"),
                JsonNode(JsonStringField("fingerprint", pin) + "," + JsonNumberField("down", "65"),
                    name: "json-dup-b", server: "dup2.sample.org"),
                JsonNode(JsonStringField("fingerprint", pin) + "," + JsonNumberField("down", "180"),
                    name: "json-dup-c", server: "dup2.sample.org")),
            Array.Empty<PersonalNode>());
        Assert.Equal(3, jsonRows.Count);
        AssertAccepted(jsonRows[0]);
        AssertRejected(jsonRows[1]);
        AssertAccepted(jsonRows[2]);
    }

    [Fact]
    public void LimitIsThirtyTwoRows()
    {
        var pin = MakePin(12);
        var rows = new List<string>();
        for (int i = 0; i < 33; i++)
        {
            var n = i.ToString(CultureInfo.InvariantCulture);
            rows.Add(YamlRow(Extra("fingerprint: " + pin, "down: 65"),
                name: "limit-" + n, server: "n" + n + ".sample.org", sni: "s" + n + ".sample.org"));
        }
        var parsed = NodeFile.Parse(YamlDoc(rows.ToArray()), Array.Empty<PersonalNode>());
        Assert.Equal(33, parsed.Count);
        for (int i = 0; i < 32; i++)
            AssertAccepted(parsed[i]);
        AssertRejected(parsed[32]);
    }
}
