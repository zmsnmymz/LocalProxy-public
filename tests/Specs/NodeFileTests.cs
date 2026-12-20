using System.Globalization;
using System.Text;
using System.Text.Json;
using DshProxy.Core;
using Xunit;

namespace DshProxy.Specs;

public sealed class NodeFileTests
{
    const string Auth = "synthetic-auth";
    const string Obfs = "synthetic-obfs";

    static PersonalNode Existing(string name = "已有节点", string server = "existing.sample.org",
        string port = "443", string auth = Auth, string sni = "existing.sample.org", string obfs = "") =>
        PersonalNode.Create(name, server, port, auth, sni, obfs);

    static string YamlRow(int i, string? name = null, string? server = null, string? port = null,
        string? password = null, string? sni = null, string extra = "")
    {
        name ??= "节点" + i.ToString(CultureInfo.InvariantCulture);
        server ??= "node" + i.ToString(CultureInfo.InvariantCulture) + ".sample.org";
        port ??= "443";
        password ??= "pw-" + i.ToString(CultureInfo.InvariantCulture);
        sni ??= "sni" + i.ToString(CultureInfo.InvariantCulture) + ".sample.org";
        return $"  - name: {name}\n    type: hysteria2\n    server: {server}\n    port: {port}\n" +
               $"    password: {password}\n    sni: {sni}\n{extra}";
    }

    static string JsonRow(int i)
    {
        var n = i.ToString(CultureInfo.InvariantCulture);
        return $"{{\"name\":\"n{n}\",\"server\":\"s{n}.sample.org\",\"port\":443,\"password\":\"pw\",\"sni\":\"s{n}.sample.org\",\"type\":\"hysteria2\"}}";
    }

    [Fact]
    public void ValidYamlMultiLineAndFields()
    {
        const string text = """
        proxies:
          - name: 合成线路一
            type: hysteria2
            server: node.sample.org
            port: 443
            password: synthetic-pass-1
            sni: sni.sample.org
          - name: 合成线路二
            type: hysteria2
            server: node2.sample.org
            port: 8443
            password: "synthetic pass 2"
            sni: sni2.sample.org
            obfs: salamander
            obfs-password: synthetic-obfs
            dedicated: true
        """;
        var rows = NodeFile.Parse(text, Array.Empty<PersonalNode>());
        Assert.Equal(2, rows.Count);
        Assert.Equal(0, rows[0].Index);
        Assert.Equal("ok", rows[0].Code);
        Assert.False(rows[0].Dedicated);
        var first = rows[0].Node!;
        Assert.Equal("合成线路一", first.Name);
        Assert.Equal("node.sample.org", first.Server);
        Assert.Equal(443, first.Port);
        Assert.Equal("synthetic-pass-1", first.Auth);
        Assert.Equal("sni.sample.org", first.Sni);
        Assert.Equal("", first.Obfs);

        Assert.Equal(1, rows[1].Index);
        Assert.Equal("ok", rows[1].Code);
        Assert.True(rows[1].Dedicated);
        var second = rows[1].Node!;
        Assert.Equal("synthetic pass 2", second.Auth);
        Assert.Equal(8443, second.Port);
        Assert.Equal(Obfs, second.Obfs);
        Assert.Equal("合成线路二", second.Name);
    }

    [Fact]
    public void ValidYamlSingleLineBracesAndInlineList()
    {
        const string block = """
        proxies:
          - {name: 单行一, type: hysteria2, server: flow.sample.org, port: 443, password: flow-pass, sni: flow.sample.org}
          - {name: 单行二, type: hysteria2, server: flow2.sample.org, port: "8443", password: "flow pass 2", sni: flow2.sample.org, dedicated: true}
        """;
        var rows = NodeFile.Parse(block, Array.Empty<PersonalNode>());
        Assert.Equal(2, rows.Count);
        Assert.All(rows, r => Assert.Equal("ok", r.Code));
        Assert.Equal("单行一", rows[0].Node!.Name);
        Assert.Equal(8443, rows[1].Node!.Port);
        Assert.Equal("flow pass 2", rows[1].Node!.Auth);
        Assert.True(rows[1].Dedicated);

        const string inline = "proxies: [{name: 行一, type: hysteria2, server: one.sample.org, port: 443, password: pw-one, sni: one.sample.org}, {name: 行二, type: hysteria2, server: two.sample.org, port: 443, password: pw-two, sni: two.sample.org}]";
        var list = NodeFile.Parse(inline, Array.Empty<PersonalNode>());
        Assert.Equal(2, list.Count);
        Assert.Equal("ok", list[0].Code);
        Assert.Equal("行一", list[0].Node!.Name);
        Assert.Equal("ok", list[1].Code);
        Assert.Equal("行二", list[1].Node!.Name);
        Assert.False(list[1].Dedicated);
    }

    [Fact]
    public void ValidJsonWithAllSupportedFields()
    {
        const string json = """
        {"version":1,"nodes":[{"name":"json-one","server":"json.sample.org","port":443,"password":"json-pass","sni":"json.sample.org","type":"hysteria2","obfs":"salamander","obfs-password":"json-obfs","dedicated":true}]}
        """;
        var rows = NodeFile.Parse(json, Array.Empty<PersonalNode>());
        Assert.Single(rows);
        Assert.Equal(0, rows[0].Index);
        Assert.Equal("ok", rows[0].Code);
        Assert.True(rows[0].Dedicated);
        var node = rows[0].Node!;
        Assert.Equal("json-one", node.Name);
        Assert.Equal("json.sample.org", node.Server);
        Assert.Equal(443, node.Port);
        Assert.Equal("json-pass", node.Auth);
        Assert.Equal("json.sample.org", node.Sni);
        Assert.Equal("json-obfs", node.Obfs);
    }

    [Fact]
    public void JsonStringPortIpv6AndSafeSkipCertVerify()
    {
        const string json = """
        {"version":1,"nodes":[{"name":"json-two","server":"2001:4860:4860::8888","port":"65535","password":"pw","sni":"json.sample.org","type":"hysteria2","dedicated":false,"skip-cert-verify":false}]}
        """;
        var rows = NodeFile.Parse(json, Array.Empty<PersonalNode>());
        Assert.Single(rows);
        Assert.Equal("ok", rows[0].Code);
        Assert.False(rows[0].Dedicated);
        Assert.Equal(65535, rows[0].Node!.Port);
        Assert.Equal("2001:4860:4860::8888", rows[0].Node!.Server);
    }

    [Fact]
    public void TypeMustBeHysteria2()
    {
        var unsupported = NodeFile.Parse("""
        proxies:
          - name: n
            type: vless
            server: n.sample.org
            port: 443
            password: pw
            sni: n.sample.org
        """, Array.Empty<PersonalNode>());
        Assert.Equal("type", unsupported.Single().Code);
        Assert.Null(unsupported.Single().Node);

        var caseVariant = NodeFile.Parse("""
        proxies:
          - {name: n, type: Hysteria2, server: n.sample.org, port: 443, password: pw, sni: n.sample.org}
        """, Array.Empty<PersonalNode>());
        Assert.Equal("type", caseVariant.Single().Code);

        var missing = NodeFile.Parse("""
        proxies:
          - name: n
            server: n.sample.org
            port: 443
            password: pw
            sni: n.sample.org
        """, Array.Empty<PersonalNode>());
        Assert.Equal("missing", missing.Single().Code);
    }

    [Fact]
    public void UnsupportedNodeFieldsRejectWholeRow()
    {
        var yaml = NodeFile.Parse("""
        proxies:
          - name: n
            type: hysteria2
            server: n.sample.org
            port: 443
            password: pw
            sni: n.sample.org
            udp: false
        """, Array.Empty<PersonalNode>());
        Assert.Equal("unsupported", yaml.Single().Code);
        Assert.Null(yaml.Single().Node);

        var nested = NodeFile.Parse("""
        proxies:
          - name: n
            type: hysteria2
            server: n.sample.org
            port: 443
            password: pw
            sni: n.sample.org
            plugin-opts:
              mode: websocket
        """, Array.Empty<PersonalNode>());
        Assert.Equal("unsupported", nested.Single().Code);

        var json = NodeFile.Parse("""
        {"version":1,"nodes":[{"name":"n","server":"n.sample.org","port":443,"password":"pw","sni":"n.sample.org","type":"hysteria2","alpn":["h2"]}]}
        """, Array.Empty<PersonalNode>());
        Assert.Equal("unsupported", json.Single().Code);

        var jsonUnknown = NodeFile.Parse("""
        {"version":1,"nodes":[{"name":"n","server":"n.sample.org","port":443,"password":"pw","sni":"n.sample.org","type":"hysteria2","plugin":"x"}]}
        """, Array.Empty<PersonalNode>());
        Assert.Equal("unsupported", jsonUnknown.Single().Code);
    }

    [Fact]
    public void TrustUnknownOrSkippedCertificateVerificationIsTrust()
    {
        foreach (var extra in new[]
        {
            "    skip-cert-verify: true\n",
            "    skip-cert-verify: \"false\"\n",
            "    ca: /synthetic/ca.pem\n",
            "    ca-str: synthetic-ca-text\n",
            "    client-fingerprint: chrome\n",
            "    fingerprint: synthetic-fingerprint\n",
            "    tls: true\n",
            "    servername: other.sample.org\n"
        })
        {
            var rows = NodeFile.Parse("proxies:\n" + YamlRow(0, extra: extra), Array.Empty<PersonalNode>());
            Assert.Equal("trust", rows.Single().Code);
            Assert.Null(rows.Single().Node);
        }

        var nested = NodeFile.Parse("""
        proxies:
          - name: n
            type: hysteria2
            server: n.sample.org
            port: 443
            password: pw
            sni: n.sample.org
            reality-opts:
              public-key: synthetic-key
        """, Array.Empty<PersonalNode>());
        Assert.Equal("trust", nested.Single().Code);

        var jsonTrue = NodeFile.Parse("""
        {"version":1,"nodes":[{"name":"n","server":"n.sample.org","port":443,"password":"pw","sni":"n.sample.org","type":"hysteria2","skip-cert-verify":true}]}
        """, Array.Empty<PersonalNode>());
        Assert.Equal("trust", jsonTrue.Single().Code);

        var jsonCa = NodeFile.Parse("""
        {"version":1,"nodes":[{"name":"n","server":"n.sample.org","port":443,"password":"pw","sni":"n.sample.org","type":"hysteria2","ca":"synthetic"}]}
        """, Array.Empty<PersonalNode>());
        Assert.Equal("trust", jsonCa.Single().Code);

        var jsonQuotedFalse = NodeFile.Parse("""
        {"version":1,"nodes":[{"name":"n","server":"n.sample.org","port":443,"password":"pw","sni":"n.sample.org","type":"hysteria2","skip-cert-verify":"false"}]}
        """, Array.Empty<PersonalNode>());
        Assert.Equal("trust", jsonQuotedFalse.Single().Code);
    }

    [Fact]
    public void MissingCertificateNameIsTrust()
    {
        var yamlMissing = NodeFile.Parse("""
        proxies:
          - name: n
            type: hysteria2
            server: n.sample.org
            port: 443
            password: pw
        """, Array.Empty<PersonalNode>());
        Assert.Equal("trust", yamlMissing.Single().Code);

        var yamlEmpty = NodeFile.Parse("""
        proxies:
          - {name: n, type: hysteria2, server: n.sample.org, port: 443, password: pw, sni: ""}
        """, Array.Empty<PersonalNode>());
        Assert.Equal("trust", yamlEmpty.Single().Code);

        var jsonMissing = NodeFile.Parse("""
        {"version":1,"nodes":[{"name":"n","server":"n.sample.org","port":443,"password":"pw","type":"hysteria2"}]}
        """, Array.Empty<PersonalNode>());
        Assert.Equal("trust", jsonMissing.Single().Code);
    }

    [Fact]
    public void PasswordIsRequiredAndNonEmpty()
    {
        var missing = NodeFile.Parse("""
        proxies:
          - name: n
            type: hysteria2
            server: n.sample.org
            port: 443
            sni: n.sample.org
        """, Array.Empty<PersonalNode>());
        Assert.Equal("password", missing.Single().Code);

        var empty = NodeFile.Parse("""
        proxies:
          - {name: n, type: hysteria2, server: n.sample.org, port: 443, password: "", sni: n.sample.org}
        """, Array.Empty<PersonalNode>());
        Assert.Equal("password", empty.Single().Code);

        var blank = NodeFile.Parse("""
        proxies:
          - {name: n, type: hysteria2, server: n.sample.org, port: 443, password: "   ", sni: n.sample.org}
        """, Array.Empty<PersonalNode>());
        Assert.Equal("password", blank.Single().Code);

        var json = NodeFile.Parse("""
        {"version":1,"nodes":[{"name":"n","server":"n.sample.org","port":443,"sni":"n.sample.org","type":"hysteria2"}]}
        """, Array.Empty<PersonalNode>());
        Assert.Equal("password", json.Single().Code);
    }

    [Fact]
    public void MissingRequiredFieldsReportMissing()
    {
        Assert.Equal("missing", NodeFile.Parse("""
        proxies:
          - type: hysteria2
            server: n.sample.org
            port: 443
            password: pw
            sni: n.sample.org
        """, Array.Empty<PersonalNode>()).Single().Code);

        Assert.Equal("missing", NodeFile.Parse("""
        proxies:
          - name: n
            type: hysteria2
            port: 443
            password: pw
            sni: n.sample.org
        """, Array.Empty<PersonalNode>()).Single().Code);

        Assert.Equal("missing", NodeFile.Parse("""
        proxies:
          - name: n
            type: hysteria2
            server: n.sample.org
            password: pw
            sni: n.sample.org
        """, Array.Empty<PersonalNode>()).Single().Code);

        Assert.Equal("missing", NodeFile.Parse("""
        {"version":1,"nodes":[{"server":"n.sample.org","port":443,"password":"pw","sni":"n.sample.org","type":"hysteria2"}]}
        """, Array.Empty<PersonalNode>()).Single().Code);
    }

    [Fact]
    public void InvalidValuesReportInvalid()
    {
        var badServers = new[] { "127.0.0.1", "192.168.1.1", "example.com", "localhost", "https://n.sample.org", "n.sample.org/path" };
        foreach (var server in badServers)
        {
            var rows = NodeFile.Parse("proxies:\n" + YamlRow(0, server: server), Array.Empty<PersonalNode>());
            Assert.Equal("invalid", rows.Single().Code);
        }

        foreach (var port in new[] { "0", "00", "0443", "65536", "99999", "-1", "4.3", "44a", "\"443 \"" })
        {
            var rows = NodeFile.Parse("proxies:\n" + YamlRow(0, port: port), Array.Empty<PersonalNode>());
            Assert.Equal("invalid", rows.Single().Code);
        }

        foreach (var sni in new[] { "localhost", "93.184.216.34", "sni.sample.org.", "-sni.sample.org", "sni_local.sample.org" })
        {
            var rows = NodeFile.Parse("proxies:\n" + YamlRow(0, sni: sni), Array.Empty<PersonalNode>());
            Assert.Equal("invalid", rows.Single().Code);
        }

        var longName = new string('名', 129);
        Assert.Equal("invalid", NodeFile.Parse("proxies:\n" + YamlRow(0, name: longName), Array.Empty<PersonalNode>()).Single().Code);

        var escapedNewline = NodeFile.Parse("proxies:\n" + YamlRow(0, name: "\"a\\nb\""), Array.Empty<PersonalNode>());
        Assert.Equal("invalid", escapedNewline.Single().Code);

        var bidi = NodeFile.Parse("proxies:\n" + YamlRow(0, name: "\"a\\u202Eb\""), Array.Empty<PersonalNode>());
        Assert.Equal("invalid", bidi.Single().Code);

        var jsonBadPort = NodeFile.Parse("""
        {"version":1,"nodes":[{"name":"n","server":"n.sample.org","port":443.5,"password":"pw","sni":"n.sample.org","type":"hysteria2"}]}
        """, Array.Empty<PersonalNode>());
        Assert.Equal("invalid", jsonBadPort.Single().Code);

        var jsonBoolPort = NodeFile.Parse("""
        {"version":1,"nodes":[{"name":"n","server":"n.sample.org","port":true,"password":"pw","sni":"n.sample.org","type":"hysteria2"}]}
        """, Array.Empty<PersonalNode>());
        Assert.Equal("invalid", jsonBoolPort.Single().Code);
    }

    [Fact]
    public void DedicatedMustBeBoolean()
    {
        Assert.Equal("invalid", NodeFile.Parse("proxies:\n" + YamlRow(0, extra: "    dedicated: yes\n"), Array.Empty<PersonalNode>()).Single().Code);
        Assert.Equal("invalid", NodeFile.Parse("proxies:\n" + YamlRow(0, extra: "    dedicated: \"true\"\n"), Array.Empty<PersonalNode>()).Single().Code);
        Assert.Equal("invalid", NodeFile.Parse("""
        {"version":1,"nodes":[{"name":"n","server":"n.sample.org","port":443,"password":"pw","sni":"n.sample.org","type":"hysteria2","dedicated":"true"}]}
        """, Array.Empty<PersonalNode>()).Single().Code);
        Assert.Equal("invalid", NodeFile.Parse("""
        {"version":1,"nodes":[{"name":"n","server":"n.sample.org","port":443,"password":"pw","sni":"n.sample.org","type":"hysteria2","dedicated":1}]}
        """, Array.Empty<PersonalNode>()).Single().Code);

        var falseRow = NodeFile.Parse("proxies:\n" + YamlRow(0, extra: "    dedicated: false\n"), Array.Empty<PersonalNode>());
        Assert.Equal("ok", falseRow.Single().Code);
        Assert.False(falseRow.Single().Dedicated);
    }

    [Fact]
    public void ObfsOnlySalamanderWithPassword()
    {
        Assert.Equal("missing", NodeFile.Parse("""
        proxies:
          - {name: n, type: hysteria2, server: n.sample.org, port: 443, password: pw, sni: n.sample.org, obfs: salamander}
        """, Array.Empty<PersonalNode>()).Single().Code);

        Assert.Equal("missing", NodeFile.Parse("""
        proxies:
          - {name: n, type: hysteria2, server: n.sample.org, port: 443, password: pw, sni: n.sample.org, obfs: salamander, obfs-password: ""}
        """, Array.Empty<PersonalNode>()).Single().Code);

        Assert.Equal("unsupported", NodeFile.Parse("""
        proxies:
          - {name: n, type: hysteria2, server: n.sample.org, port: 443, password: pw, sni: n.sample.org, obfs: http, obfs-password: x}
        """, Array.Empty<PersonalNode>()).Single().Code);

        Assert.Equal("invalid", NodeFile.Parse("""
        proxies:
          - {name: n, type: hysteria2, server: n.sample.org, port: 443, password: pw, sni: n.sample.org, obfs-password: x}
        """, Array.Empty<PersonalNode>()).Single().Code);

        Assert.Equal("invalid", NodeFile.Parse("""
        {"version":1,"nodes":[{"name":"n","server":"n.sample.org","port":443,"password":"pw","sni":"n.sample.org","type":"hysteria2","obfs":null}]}
        """, Array.Empty<PersonalNode>()).Single().Code);

        var ok = NodeFile.Parse("""
        proxies:
          - {name: n, type: hysteria2, server: n.sample.org, port: 443, password: pw, sni: n.sample.org, obfs: salamander, obfs-password: synthetic-obfs}
        """, Array.Empty<PersonalNode>());
        Assert.Equal("ok", ok.Single().Code);
        Assert.Equal(Obfs, ok.Single().Node!.Obfs);
    }

    [Fact]
    public void DuplicateKeysAreRejected()
    {
        var yamlBlock = NodeFile.Parse("""
        proxies:
          - name: a
            name: b
            type: hysteria2
            server: a.sample.org
            port: 443
            password: pw
            sni: a.sample.org
        """, Array.Empty<PersonalNode>());
        Assert.Equal("duplicate", yamlBlock.Single().Code);
        Assert.Equal(0, yamlBlock.Single().Index);

        var yamlFlow = NodeFile.Parse("""
        proxies:
          - {name: a, name: b, type: hysteria2, server: a.sample.org, port: 443, password: pw, sni: a.sample.org}
        """, Array.Empty<PersonalNode>());
        Assert.Equal("duplicate", yamlFlow.Single().Code);

        var jsonNode = NodeFile.Parse("""
        {"version":1,"nodes":[{"name":"a","name":"b","type":"hysteria2","server":"a.sample.org","port":443,"password":"pw","sni":"a.sample.org"}]}
        """, Array.Empty<PersonalNode>());
        Assert.Equal("duplicate", jsonNode.Single().Code);
        Assert.Equal(0, jsonNode.Single().Index);

        var yamlTop = NodeFile.Parse("""
        proxies:
          - {name: a, type: hysteria2, server: a.sample.org, port: 443, password: pw, sni: a.sample.org}
        proxies:
          - {name: b, type: hysteria2, server: b.sample.org, port: 443, password: pw, sni: b.sample.org}
        """, Array.Empty<PersonalNode>());
        Assert.Single(yamlTop);
        Assert.Equal("duplicate", yamlTop.Single().Code);
        Assert.Equal(-1, yamlTop.Single().Index);

        var jsonTop = NodeFile.Parse("""
        {"version":1,"nodes":[],"version":1}
        """, Array.Empty<PersonalNode>());
        Assert.Single(jsonTop);
        Assert.Equal("duplicate", jsonTop.Single().Code);
    }

    [Fact]
    public void DuplicateNamesAndServerPortsReportDuplicate()
    {
        var sameName = NodeFile.Parse("""
        proxies:
          - {name: 同名, type: hysteria2, server: a.sample.org, port: 443, password: pw, sni: a.sample.org}
          - {name: 同名, type: hysteria2, server: b.sample.org, port: 443, password: pw, sni: b.sample.org}
        """, Array.Empty<PersonalNode>());
        Assert.Equal(2, sameName.Count);
        Assert.Equal("ok", sameName[0].Code);
        Assert.Equal("duplicate", sameName[1].Code);
        Assert.Equal(1, sameName[1].Index);
        Assert.Null(sameName[1].Node);

        var sameEndpoint = NodeFile.Parse("""
        proxies:
          - {name: 甲, type: hysteria2, server: Same.Sample.org, port: 443, password: pw, sni: same.sample.org}
          - {name: 乙, type: hysteria2, server: same.sample.org, port: 443, password: pw, sni: same.sample.org}
        """, Array.Empty<PersonalNode>());
        Assert.Equal("ok", sameEndpoint[0].Code);
        Assert.Equal("duplicate", sameEndpoint[1].Code);

        var differentPort = NodeFile.Parse("""
        proxies:
          - {name: 甲, type: hysteria2, server: same.sample.org, port: 443, password: pw, sni: same.sample.org}
          - {name: 乙, type: hysteria2, server: same.sample.org, port: 8443, password: pw, sni: same.sample.org}
        """, Array.Empty<PersonalNode>());
        Assert.All(differentPort, r => Assert.Equal("ok", r.Code));
    }

    [Fact]
    public void DuplicatesAgainstExistingNodesAreRejected()
    {
        var existing = new[] { Existing() };
        var rows = NodeFile.Parse("""
        proxies:
          - {name: 已有节点, type: hysteria2, server: other.sample.org, port: 443, password: pw, sni: other.sample.org}
          - {name: 新节点, type: hysteria2, server: EXISTING.sample.org, port: 443, password: pw, sni: existing.sample.org}
          - {name: 新节点二, type: hysteria2, server: fresh.sample.org, port: 443, password: pw, sni: fresh.sample.org}
        """, existing);
        Assert.Equal(3, rows.Count);
        Assert.Equal("duplicate", rows[0].Code);
        Assert.Equal("duplicate", rows[1].Code);
        Assert.Equal("ok", rows[2].Code);
        Assert.Equal("新节点二", rows[2].Node!.Name);
    }

    [Fact]
    public void InvalidRowsDoNotReserveNamesOrEndpoints()
    {
        var rows = NodeFile.Parse("""
        proxies:
          - {name: 同名, type: hysteria2, server: same.sample.org, port: 0, password: pw, sni: same.sample.org}
          - {name: 同名, type: hysteria2, server: same.sample.org, port: 443, password: pw, sni: same.sample.org}
        """, Array.Empty<PersonalNode>());
        Assert.Equal(2, rows.Count);
        Assert.Equal("invalid", rows[0].Code);
        Assert.Equal("ok", rows[1].Code);
        Assert.Equal("同名", rows[1].Node!.Name);
    }

    [Fact]
    public void ThirtyTwoNodeLimitIsReportedPerRow()
    {
        var sb = new StringBuilder("proxies:\n");
        for (int i = 0; i < 34; i++) sb.Append(YamlRow(i));
        var rows = NodeFile.Parse(sb.ToString(), Array.Empty<PersonalNode>());
        Assert.Equal(34, rows.Count);
        for (int i = 0; i < 32; i++)
        {
            Assert.Equal("ok", rows[i].Code);
            Assert.Equal(i, rows[i].Index);
            Assert.NotNull(rows[i].Node);
        }
        for (int i = 32; i < 34; i++)
        {
            Assert.Equal("limit", rows[i].Code);
            Assert.Equal(i, rows[i].Index);
            Assert.Null(rows[i].Node);
            Assert.False(rows[i].Dedicated);
        }
    }

    [Fact]
    public void ExistingNodesCountTowardLimit()
    {
        var existing = new[] { Existing() };
        var sb = new StringBuilder("proxies:\n");
        for (int i = 0; i < 32; i++) sb.Append(YamlRow(i));
        var rows = NodeFile.Parse(sb.ToString(), existing);
        Assert.Equal(32, rows.Count);
        for (int i = 0; i < 31; i++) Assert.Equal("ok", rows[i].Code);
        Assert.Equal("limit", rows[31].Code);
        Assert.Null(rows[31].Node);
    }

    [Fact]
    public void FiveHundredTwelveRowsAreAllowedButMoreOverflows()
    {
        var sb = new StringBuilder("proxies:\n");
        for (int i = 0; i < 512; i++) sb.Append(YamlRow(i));
        var rows = NodeFile.Parse(sb.ToString(), Array.Empty<PersonalNode>());
        Assert.Equal(512, rows.Count);
        Assert.Equal("ok", rows[0].Code);
        Assert.Equal("ok", rows[31].Code);
        Assert.Equal("limit", rows[32].Code);
        Assert.Equal("limit", rows[511].Code);
        Assert.Equal(511, rows[511].Index);

        var overflow = NodeFile.Parse(sb.ToString() + YamlRow(512), Array.Empty<PersonalNode>());
        Assert.Single(overflow);
        Assert.Equal("overflow", overflow.Single().Code);
        Assert.Equal(-1, overflow.Single().Index);
        Assert.Null(overflow.Single().Node);
    }

    [Fact]
    public void JsonAndInlineFlowRowLimitsOverflow()
    {
        var yamlFlow = new StringBuilder("proxies: [");
        for (int i = 0; i < 513; i++)
        {
            if (i > 0) yamlFlow.Append(", ");
            var n = i.ToString(CultureInfo.InvariantCulture);
            yamlFlow.Append($"{{name: n{n}, type: hysteria2, server: s{n}.sample.org, port: 443, password: pw, sni: s{n}.sample.org}}");
        }
        yamlFlow.Append(']');
        var flowRows = NodeFile.Parse(yamlFlow.ToString(), Array.Empty<PersonalNode>());
        Assert.Single(flowRows);
        Assert.Equal("overflow", flowRows.Single().Code);

        var json = new StringBuilder("{\"version\":1,\"nodes\":[");
        for (int i = 0; i < 513; i++)
        {
            if (i > 0) json.Append(',');
            json.Append(JsonRow(i));
        }
        json.Append("]}");
        var jsonRows = NodeFile.Parse(json.ToString(), Array.Empty<PersonalNode>());
        Assert.Single(jsonRows);
        Assert.Equal("overflow", jsonRows.Single().Code);

        var json512 = new StringBuilder("{\"version\":1,\"nodes\":[");
        for (int i = 0; i < 512; i++)
        {
            if (i > 0) json512.Append(',');
            json512.Append(JsonRow(i));
        }
        json512.Append("]}");
        var rows512 = NodeFile.Parse(json512.ToString(), Array.Empty<PersonalNode>());
        Assert.Equal(512, rows512.Count);
        Assert.Equal("ok", rows512[0].Code);
        Assert.Equal("limit", rows512[511].Code);
    }

    [Fact]
    public void ByteLimitIsInclusiveAndOverflowIsExplicit()
    {
        const string valid = "proxies:\n  - {name: 边界, type: hysteria2, server: edge.sample.org, port: 443, password: pw, sni: edge.sample.org}";
        int bytes = Encoding.UTF8.GetByteCount(valid);
        int padding = 512 * 1024 - bytes - 1;
        Assert.True(padding > 0);
        string exact = valid + "\n" + new string(' ', padding);
        Assert.Equal(512 * 1024, Encoding.UTF8.GetByteCount(exact));
        var rows = NodeFile.Parse(exact, Array.Empty<PersonalNode>());
        Assert.Single(rows);
        Assert.Equal("ok", rows[0].Code);

        string over = exact + " ";
        Assert.Equal(512 * 1024 + 1, Encoding.UTF8.GetByteCount(over));
        var overflow = NodeFile.Parse(over, Array.Empty<PersonalNode>());
        Assert.Single(overflow);
        Assert.Equal("overflow", overflow.Single().Code);
        Assert.Null(overflow.Single().Node);

        var multibyte = NodeFile.Parse(new string('名', 262145), Array.Empty<PersonalNode>());
        Assert.Single(multibyte);
        Assert.Equal("overflow", multibyte.Single().Code);
    }

    [Fact]
    public void AnchorsAliasesAndTagsAreRejected()
    {
        var topAnchor = NodeFile.Parse("""
        base: &base
          name: n
        proxies:
          - {name: n, type: hysteria2, server: n.sample.org, port: 443, password: pw, sni: n.sample.org}
        """, Array.Empty<PersonalNode>());
        Assert.Single(topAnchor);
        Assert.Equal("syntax", topAnchor.Single().Code);

        var topAlias = NodeFile.Parse("""
        base: *base
        proxies: []
        """, Array.Empty<PersonalNode>());
        Assert.Equal("syntax", topAlias.Single().Code);

        var topTag = NodeFile.Parse("""
        base: !tag value
        proxies: []
        """, Array.Empty<PersonalNode>());
        Assert.Equal("syntax", topTag.Single().Code);

        var proxiesAnchor = NodeFile.Parse("""
        proxies: &p [{name: n, type: hysteria2, server: n.sample.org, port: 443, password: pw, sni: n.sample.org}]
        """, Array.Empty<PersonalNode>());
        Assert.Equal("syntax", proxiesAnchor.Single().Code);

        var nodeAnchor = NodeFile.Parse("""
        proxies:
          - &a {name: n, type: hysteria2, server: n.sample.org, port: 443, password: pw, sni: n.sample.org}
        """, Array.Empty<PersonalNode>());
        Assert.Equal("syntax", nodeAnchor.Single().Code);

        var nodeAlias = NodeFile.Parse("""
        proxies:
          - *a
        """, Array.Empty<PersonalNode>());
        Assert.Equal("syntax", nodeAlias.Single().Code);

        var nodeTag = NodeFile.Parse("""
        proxies:
          - !!map {name: n, type: hysteria2, server: n.sample.org, port: 443, password: pw, sni: n.sample.org}
        """, Array.Empty<PersonalNode>());
        Assert.Equal("syntax", nodeTag.Single().Code);

        var fieldAnchor = NodeFile.Parse("proxies:\n" + YamlRow(0, password: "&p pw"), Array.Empty<PersonalNode>());
        Assert.Equal("syntax", fieldAnchor.Single().Code);

        var fieldAlias = NodeFile.Parse("proxies:\n" + YamlRow(0, password: "*p"), Array.Empty<PersonalNode>());
        Assert.Equal("syntax", fieldAlias.Single().Code);

        var fieldTag = NodeFile.Parse("proxies:\n" + YamlRow(0, password: "!!str pw"), Array.Empty<PersonalNode>());
        Assert.Equal("syntax", fieldTag.Single().Code);

        var nonNodeAnchor = NodeFile.Parse("""
        rules:
          - &r MATCH,DIRECT
        proxies: []
        """, Array.Empty<PersonalNode>());
        Assert.Equal("syntax", nonNodeAnchor.Single().Code);

        var nonNodeAlias = NodeFile.Parse("""
        rules:
          - *r
        proxies: []
        """, Array.Empty<PersonalNode>());
        Assert.Equal("syntax", nonNodeAlias.Single().Code);
    }

    [Fact]
    public void LiteralAsteriskAndQuotedIndicatorsAreNotReferences()
    {
        var rows = NodeFile.Parse("proxies:\n" + YamlRow(0, name: "\"a*b\""), Array.Empty<PersonalNode>());
        Assert.Equal("ok", rows.Single().Code);
        Assert.Equal("a*b", rows.Single().Node!.Name);

        var quotedNonNode = NodeFile.Parse("""
        note: "&not-an-anchor *not-an-alias !not-a-tag"
        proxies: []
        """, Array.Empty<PersonalNode>());
        Assert.Empty(quotedNonNode);
    }

    [Fact]
    public void NonNodeSectionsAreIgnoredAndNotInherited()
    {
        var text = """
        mixed-port: 7890
        proxy-groups:
          - name: 组
            type: select
            proxies:
              - {name: 嵌套行, type: hysteria2, server: nested.sample.org, port: 443, password: pw, sni: nested.sample.org}
        rules:
          - MATCH,DIRECT
        proxies:
          - {name: 正式行, type: hysteria2, server: real.sample.org, port: 443, password: pw, sni: real.sample.org}
        """;
        var rows = NodeFile.Parse(text, Array.Empty<PersonalNode>());
        Assert.Single(rows);
        Assert.Equal("ok", rows[0].Code);
        Assert.Equal("正式行", rows[0].Node!.Name);

        var nestedOnly = NodeFile.Parse("""
        proxy-groups:
          - name: 组
            proxies:
              - {name: 嵌套行, type: hysteria2, server: nested.sample.org, port: 443, password: pw, sni: nested.sample.org}
        """, Array.Empty<PersonalNode>());
        Assert.Single(nestedOnly);
        Assert.Equal("missing", nestedOnly.Single().Code);
    }

    [Fact]
    public void MissingOrEmptyInputIsReported()
    {
        Assert.Equal("missing", NodeFile.Parse("", Array.Empty<PersonalNode>()).Single().Code);
        Assert.Equal("missing", NodeFile.Parse("   \n\n", Array.Empty<PersonalNode>()).Single().Code);
        Assert.Equal("missing", NodeFile.Parse("rules:\n  - MATCH,DIRECT\n", Array.Empty<PersonalNode>()).Single().Code);
        Assert.Equal("missing", NodeFile.Parse(null!, Array.Empty<PersonalNode>()).Single().Code);
        Assert.Equal("missing", NodeFile.Parse("# only comment\n", Array.Empty<PersonalNode>()).Single().Code);
    }

    [Fact]
    public void EmptyProxyListsReturnNoRows()
    {
        Assert.Empty(NodeFile.Parse("proxies:\n", Array.Empty<PersonalNode>()));
        Assert.Empty(NodeFile.Parse("proxies: []", Array.Empty<PersonalNode>()));
        Assert.Empty(NodeFile.Parse("proxies: # empty\n", Array.Empty<PersonalNode>()));
        Assert.Empty(NodeFile.Parse("""{"version":1,"nodes":[]}""", Array.Empty<PersonalNode>()));
        Assert.Empty(NodeFile.Parse("""
        mixed-port: 7890
        proxies:
        rules:
          - MATCH,DIRECT
        """, Array.Empty<PersonalNode>()));
    }

    [Fact]
    public void JsonValidationRejectsMalformedAndUnsupported()
    {
        Assert.Equal("syntax", NodeFile.Parse("""{"version":1,"nodes":[""", Array.Empty<PersonalNode>()).Single().Code);
        Assert.Equal("syntax", NodeFile.Parse("""[]""", Array.Empty<PersonalNode>()).Single().Code);
        Assert.Equal("syntax", NodeFile.Parse("""{"version":1,"nodes":[],}""", Array.Empty<PersonalNode>()).Single().Code);
        Assert.Equal("syntax", NodeFile.Parse("""{"version":1,/*c*/"nodes":[]}""", Array.Empty<PersonalNode>()).Single().Code);
        Assert.Equal("missing", NodeFile.Parse("""{"nodes":[]}""", Array.Empty<PersonalNode>()).Single().Code);
        Assert.Equal("missing", NodeFile.Parse("""{"version":1}""", Array.Empty<PersonalNode>()).Single().Code);
        Assert.Equal("unsupported", NodeFile.Parse("""{"version":2,"nodes":[]}""", Array.Empty<PersonalNode>()).Single().Code);
        Assert.Equal("unsupported", NodeFile.Parse("""{"version":"1","nodes":[]}""", Array.Empty<PersonalNode>()).Single().Code);
        Assert.Equal("unsupported", NodeFile.Parse("""{"version":1,"nodes":[],"extra":true}""", Array.Empty<PersonalNode>()).Single().Code);
        Assert.Equal("invalid", NodeFile.Parse("""{"version":1,"nodes":{}}""", Array.Empty<PersonalNode>()).Single().Code);
        Assert.Equal("invalid", NodeFile.Parse("""{"version":1,"nodes":[1]}""", Array.Empty<PersonalNode>()).Single().Code);
    }

    [Fact]
    public void AmbiguousYamlIsRejected()
    {
        var tabIndent = NodeFile.Parse("proxies:\n\t- {name: n, type: hysteria2, server: n.sample.org, port: 443, password: pw, sni: n.sample.org}\n",
            Array.Empty<PersonalNode>());
        Assert.Single(tabIndent);
        Assert.Equal("syntax", tabIndent.Single().Code);

        var colonSpace = NodeFile.Parse("proxies:\n" + YamlRow(0, password: "a: b"), Array.Empty<PersonalNode>());
        Assert.Equal("syntax", colonSpace.Single().Code);

        var flowColonSpace = NodeFile.Parse("""
        proxies:
          - {name: n, type: hysteria2, server: n.sample.org, port: 443, password: a: b, sni: n.sample.org}
        """, Array.Empty<PersonalNode>());
        Assert.Equal("syntax", flowColonSpace.Single().Code);

        var multiDoc = NodeFile.Parse("""
        ---
        proxies: []
        ---
        proxies: []
        """, Array.Empty<PersonalNode>());
        Assert.Single(multiDoc);
        Assert.Equal("syntax", multiDoc.Single().Code);

        var afterEnd = NodeFile.Parse("""
        proxies: []
        ...
        proxies: []
        """, Array.Empty<PersonalNode>());
        Assert.Single(afterEnd);
        Assert.Equal("syntax", afterEnd.Single().Code);

        var duplicateMarker = NodeFile.Parse("""
        ---
        ---
        proxies: []
        """, Array.Empty<PersonalNode>());
        Assert.Equal("syntax", duplicateMarker.Single().Code);

        var trailingComma = NodeFile.Parse("""
        proxies: [{name: n, type: hysteria2, server: n.sample.org, port: 443, password: pw, sni: n.sample.org},]
        """, Array.Empty<PersonalNode>());
        Assert.Equal("syntax", trailingComma.Single().Code);

        var flowTrailingComma = NodeFile.Parse("""
        proxies:
          - {name: n, type: hysteria2, server: n.sample.org, port: 443, password: pw, sni: n.sample.org,}
        """, Array.Empty<PersonalNode>());
        Assert.Equal("syntax", flowTrailingComma.Single().Code);
    }

    [Fact]
    public void CrLfBomCommentsAndMarkersAreAccepted()
    {
        var text = "\uFEFF---\r\n" +
            "# 合成注释\r\n" +
            "proxies: # 节点列表\r\n" +
            "  # 条目注释\r\n" +
            "  - {name: 注释行, type: hysteria2, server: comment.sample.org, port: 443, password: pw, sni: comment.sample.org} # 行尾\r\n" +
            "...\r\n";
        var rows = NodeFile.Parse(text, Array.Empty<PersonalNode>());
        Assert.Single(rows);
        Assert.Equal("ok", rows[0].Code);
        Assert.Equal("注释行", rows[0].Node!.Name);

        var dashOnly = NodeFile.Parse("""
        proxies:
          -
            name: 多行
            type: hysteria2
            server: multi.sample.org
            port: 443
            password: pw
            sni: multi.sample.org
        """, Array.Empty<PersonalNode>());
        Assert.Equal("ok", dashOnly.Single().Code);
        Assert.Equal("多行", dashOnly.Single().Node!.Name);

        var zeroIndent = NodeFile.Parse("""
        proxies:
        - {name: 顶格, type: hysteria2, server: top.sample.org, port: 443, password: pw, sni: top.sample.org}
        rules:
        - MATCH,DIRECT
        """, Array.Empty<PersonalNode>());
        Assert.Equal("ok", zeroIndent.Single().Code);
        Assert.Equal("顶格", zeroIndent.Single().Node!.Name);
    }

    [Fact]
    public void QuotedScalarsAndEscapesAreDecoded()
    {
        const string text = """
        proxies:
          - name: '合成 ''引号'' 节点'
            type: hysteria2
            server: quoted.sample.org
            port: "443"
            password: "pass\"word\\x"
            sni: quoted.sample.org
        """;
        var rows = NodeFile.Parse(text, Array.Empty<PersonalNode>());
        Assert.Equal("ok", rows.Single().Code);
        Assert.Equal("合成 '引号' 节点", rows.Single().Node!.Name);
        Assert.Equal("pass\"word\\x", rows.Single().Node!.Auth);
        Assert.Equal(443, rows.Single().Node!.Port);

        var json = NodeFile.Parse("""
        {"version":1,"nodes":[{"name":"json-\u8282\u70B9","server":"json.sample.org","port":443,"password":"json\u0041pass","sni":"json.sample.org","type":"hysteria2"}]}
        """, Array.Empty<PersonalNode>());
        Assert.Equal("ok", json.Single().Code);
        Assert.Equal("json-节点", json.Single().Node!.Name);
        Assert.Equal("jsonApass", json.Single().Node!.Auth);
    }

    [Fact]
    public void ErrorsNeverEchoInput()
    {
        const string secret = "TOP-SECRET-INPUT-987";
        var json = NodeFile.Parse($$"""
        {"version":1,"nodes":[{"name":"{{secret}}","server":"{{secret}}","port":"{{secret}}","password":"{{secret}}","sni":"{{secret}}","type":"{{secret}}","foo":"{{secret}}"}]}
        """, Array.Empty<PersonalNode>());
        Assert.Single(json);
        Assert.Equal("unsupported", json.Single().Code);
        Assert.Null(json.Single().Node);
        Assert.DoesNotContain(secret, json.Single().Code);
        Assert.DoesNotContain(secret, json.Single().ToString());
        Assert.DoesNotContain(secret, JsonSerializer.Serialize(json.Single()));

        var yaml = NodeFile.Parse($"proxies:\n  - name: {secret}\n    type: hysteria2\n    server: {secret}\n    port: {secret}\n    password: {secret}\n    sni: {secret}\n", Array.Empty<PersonalNode>());
        Assert.Single(yaml);
        Assert.Equal("invalid", yaml.Single().Code);
        Assert.DoesNotContain(secret, yaml.Single().ToString());
        Assert.DoesNotContain(secret, JsonSerializer.Serialize(yaml.Single()));

        var global = NodeFile.Parse($"proxies:\n\t- {secret}\n", Array.Empty<PersonalNode>());
        Assert.Single(global);
        Assert.Equal("syntax", global.Single().Code);
        Assert.DoesNotContain(secret, global.Single().Code);
        Assert.DoesNotContain(secret, global.Single().ToString());
    }

    [Fact]
    public void RowShapeRedactsNodeInToStringAndJson()
    {
        var node = PersonalNode.Create("合成名", "shape.sample.org", "443", "shape-secret", "shape.sample.org", Obfs);
        var row = new ImportRow(3, node, "ok", true);
        var text = row.ToString();
        Assert.Contains("3", text);
        Assert.Contains("ok", text);
        Assert.DoesNotContain("合成名", text);
        Assert.DoesNotContain("shape.sample.org", text);
        Assert.DoesNotContain("shape-secret", text);
        Assert.DoesNotContain(Obfs, text);

        var json = JsonSerializer.Serialize(row);
        Assert.Contains("\"Index\":3", json);
        Assert.Contains("\"Code\":\"ok\"", json);
        Assert.Contains("\"Dedicated\":true", json);
        Assert.DoesNotContain("Node", json);
        Assert.DoesNotContain("合成名", json);
        Assert.DoesNotContain("shape.sample.org", json);
        Assert.DoesNotContain("shape-secret", json);
        Assert.DoesNotContain(Obfs, json);

        var property = typeof(ImportRow).GetProperty("Node");
        Assert.NotNull(property);
        var attrs = property!.GetCustomAttributes(typeof(System.Text.Json.Serialization.JsonIgnoreAttribute), false);
        Assert.Single(attrs);
    }

    [Fact]
    public void ExistingInputIsNotMutatedAndNullTreatedAsEmpty()
    {
        var existing = new List<PersonalNode> { Existing() };
        var rows = NodeFile.Parse("""
        proxies:
          - {name: 新节点, type: hysteria2, server: fresh.sample.org, port: 443, password: pw, sni: fresh.sample.org}
        """, existing);
        Assert.Equal("ok", rows.Single().Code);
        Assert.Single(existing);
        Assert.Equal("已有节点", existing[0].Name);

        var nullExisting = NodeFile.Parse("""
        proxies:
          - {name: 新节点, type: hysteria2, server: fresh.sample.org, port: 443, password: pw, sni: fresh.sample.org}
        """, null!);
        Assert.Equal("ok", nullExisting.Single().Code);
    }

    [Fact]
    public void MixedRowsKeepIndexesAndErrorRowsAreEmpty()
    {
        var rows = NodeFile.Parse("""
        proxies:
          - {name: 甲, type: hysteria2, server: a.sample.org, port: 443, password: pw, sni: a.sample.org}
          - {name: 乙, type: vless, server: b.sample.org, port: 443, password: pw, sni: b.sample.org, dedicated: true}
          - {name: 丙, type: hysteria2, server: c.sample.org, port: 443, password: pw, sni: c.sample.org, dedicated: true}
        """, Array.Empty<PersonalNode>());
        Assert.Equal(3, rows.Count);
        Assert.Equal(0, rows[0].Index);
        Assert.Equal("ok", rows[0].Code);
        Assert.NotNull(rows[0].Node);
        Assert.Equal(1, rows[1].Index);
        Assert.Equal("type", rows[1].Code);
        Assert.Null(rows[1].Node);
        Assert.False(rows[1].Dedicated);
        Assert.Equal(2, rows[2].Index);
        Assert.Equal("ok", rows[2].Code);
        Assert.True(rows[2].Dedicated);
        Assert.NotNull(rows[2].Node);
    }
}
