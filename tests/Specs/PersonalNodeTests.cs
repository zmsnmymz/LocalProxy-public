using System.Reflection;
using System.Text.Json;
using DshProxy.Core;
using Xunit;

namespace DshProxy.Specs;

public sealed class PersonalNodeTests
{
    const string Auth = "synthetic-auth-value";
    const string Obfs = "synthetic-obfs-value";

    static PersonalNode Make(string name = "节点一", string server = "node.sample.org", string port = "443",
        string auth = Auth, string sni = "sni.sample.org", string obfs = "") =>
        PersonalNode.Create(name, server, port, auth, sni, obfs);

    static void Bad(string? name = "节点一", string? server = "node.sample.org", string? port = "443",
        string? auth = Auth, string? sni = "sni.sample.org", string? obfs = "")
    {
        var ex = Assert.Throws<ArgumentException>(() =>
            PersonalNode.Create(name!, server!, port!, auth!, sni!, obfs!));
        Assert.All(ex.Message, c => Assert.InRange(c, '\u4e00', '\u9fff'));
    }

    [Fact]
    public void ValidInputsAreKeptVerbatim()
    {
        var node = Make(name: "我的 节点", server: "Node.Sample.ORG", port: "443", auth: "a b:c/+==",
            sni: "sni.sample.org", obfs: Obfs);
        Assert.Equal("我的 节点", node.Name);
        Assert.Equal("Node.Sample.ORG", node.Server);
        Assert.Equal(443, node.Port);
        Assert.Equal("a b:c/+==", node.Auth);
        Assert.Equal("sni.sample.org", node.Sni);
        Assert.Equal(Obfs, node.Obfs);

        Assert.Equal(1, Make(port: "1").Port);
        Assert.Equal(65535, Make(port: "65535").Port);
        Assert.Equal("", Make(obfs: "").Obfs);
        Assert.Equal("2001:4860:4860::8888", Make(server: "2001:4860:4860::8888").Server);
        Assert.Equal("2606:4700:4700::1111", Make(server: "2606:4700:4700::1111").Server);
        Assert.Equal("93.184.216.34", Make(server: "93.184.216.34").Server);
        Assert.Equal("xn--fiqs8s.com", Make(server: "xn--fiqs8s.com", sni: "xn--fiqs8s.com").Sni);
        Assert.Equal("a-b.c-d.org", Make(server: "a-b.c-d.org").Server);
        Assert.Equal("x--y.sample.org", Make(server: "x--y.sample.org").Server);
        Assert.Equal("a-b.sample.org", Make(server: "a-b.sample.org").Server);
        Assert.Equal("node.sample.co.uk", Make(server: "node.sample.co.uk").Server);
        Assert.Equal("NODE.SAMPLE.ORG", Make(server: "NODE.SAMPLE.ORG").Server);
        Assert.Equal("xn--bcher-kva.sample.org", Make(server: "xn--bcher-kva.sample.org").Server);
    }

    [Fact]
    public void ShapeIsSealedWithPrivateConstructorAndReadOnlyProperties()
    {
        var type = typeof(PersonalNode);
        Assert.True(type.IsSealed);
        Assert.Empty(type.GetConstructors(BindingFlags.Public | BindingFlags.Instance));
        foreach (var name in new[] { "Name", "Server", "Port", "Auth", "Sni", "Obfs" })
        {
            var prop = type.GetProperty(name, BindingFlags.Public | BindingFlags.Instance);
            Assert.NotNull(prop);
            Assert.Null(prop!.SetMethod);
        }
    }

    [Fact]
    public void ToStringAndJsonDoNotExposeSecrets()
    {
        var node = Make(obfs: Obfs);
        var text = node.ToString();
        Assert.DoesNotContain(Auth, text);
        Assert.DoesNotContain(Obfs, text);
        Assert.DoesNotContain(node.Name, text);
        Assert.DoesNotContain(node.Server, text);
        Assert.DoesNotContain(node.Sni, text);

        var json = JsonSerializer.Serialize(Make(obfs: Obfs));
        Assert.DoesNotContain(Auth, json);
        Assert.DoesNotContain(Obfs, json);
        Assert.Contains("node.sample.org", json);
        Assert.Contains("sni.sample.org", json);
        Assert.Contains("443", json);
    }

    [Fact]
    public void NameRejectsControlsAndBidiAndLengths()
    {
        Bad(name: null);
        Bad(name: "");
        Bad(name: "   ");
        Bad(name: "a\nb");
        Bad(name: "a\tb");
        Bad(name: "a\u0000b");
        Bad(name: "a\u200Bb");
        Bad(name: "a\u202Eb");
        Bad(name: "a\u2066b");
        Bad(name: "a\u2028b");
        Bad(name: "a\uD800b");
        Bad(name: "a\u200Fb");
        Bad(name: "a\u061Cb");
        Bad(name: "a\u202Ab");
        Bad(name: "a\u2069b");
        Bad(name: new string('名', 129));

        var max = new string('名', 128);
        Assert.Equal(max, Make(name: max).Name);
    }

    [Fact]
    public void ServerRejectsLocalReservedAndAmbiguousNumbers()
    {
        foreach (var server in new[]
        {
            null, "", " ", "127.0.0.1", "127.1", "10.0.0.1", "172.16.0.1", "172.31.255.255",
            "192.168.1.1", "169.254.1.1", "100.64.0.1", "100.127.255.255", "0.0.0.0", "224.0.0.1",
            "239.255.255.250", "240.0.0.1", "255.255.255.255", "192.0.0.1", "192.0.2.1",
            "198.18.0.1", "198.51.100.1", "203.0.113.1", "192.88.99.1", "192.31.196.1", "192.52.193.1",
            "192.175.48.1", "01.2.3.4", "1.2.3.04", "1.2.3", "1.2.3.4.5", "1.2.3.256", "1.2.3.999",
            "2130706433", "0x7f000001", "0x7f.0.0.1", "127.0.0.1:443", "1.2.3.4/24"
        })
            Bad(server: server);
    }

    [Fact]
    public void ServerRejectsNonCanonicalAndSpecialIpv6()
    {
        foreach (var server in new[]
        {
            "[2001:4860:4860::8888]", "2001:4860:4860::8888%eth0", "2001:4860:4860::8888%25eth0",
            "::", "::1", "fe80::1", "fc00::1", "fd00::1", "ff02::1", "::ffff:8.8.8.8",
            "::ffff:93.184.216.34", "2001:db8::1", "2001::1", "2001:2::1", "2002::1", "3ffe::1",
            "3fff::1", "2001:4860:4860:0:0:0:0:8888", "2606:4700:4700::ABCD",
            "2001:4860:4860::8888%", "2001:4860:4860::8888:"
        })
            Bad(server: server);

        Assert.Equal("2001:4860:4860::8888", Make(server: "2001:4860:4860::8888").Server);
        Assert.Equal("2a00:1450:4001:81b::200e", Make(server: "2a00:1450:4001:81b::200e").Server);
    }

    [Fact]
    public void ServerRejectsBadDnsUrlScriptAndNewlines()
    {
        var longLabel = new string('a', 64) + ".sample.org";
        var maxHost = new string('a', 63) + "." + new string('b', 63) + "." + new string('c', 63) + "." + new string('d', 61);
        var tooLong = new string('a', 63) + "." + new string('b', 63) + "." + new string('c', 63) + "." + new string('d', 62);
        foreach (var server in new[]
        {
            "localhost", "local", "foo", "node.local", "node.localhost", "node.lan", "node.internal",
            "node.localdomain", "node.home", "node.corp", "node.intranet", "node.private",
            "node.invalid", "node.test", "node.onion", "node.arpa", "node.alt", "a.onion",
            "example.com", "www.example.org", "node.example.net",
            ".sample.org", "sample.org.", "a..sample.org", "-a.sample.org",
            "a-.sample.org", "ab--cd.sample.org", "a_b.sample.org", "a b.sample.org", longLabel, tooLong,
            "sample.org:443", "https://sample.org", "sample.org/path", "sample.org?q=1", "sample.org#x",
            "javascript:alert(1)", "sample.org\nother.org", "sample.org\r", "sample.org\t", "sample.org ",
            "sample.123", "sample.c0m", "sample.a", "xn--fiqs8s", "xn--a.com", "xn--abc-.com",
            "xn--.com", "xn--.sample.org", "节点.中国", "sample。org", "sample.org\\x", "<script>.org"
        })
            Bad(server: server);

        Assert.Equal(maxHost, Make(server: maxHost).Server);
        Assert.Equal("xn--fiqs8s.com", Make(server: "xn--fiqs8s.com").Server);
        Assert.Equal("a-b.c-d.sample.org", Make(server: "a-b.c-d.sample.org").Server);
    }

    [Fact]
    public void SniIsRequiredValidDnsOnly()
    {
        foreach (var sni in new[]
        {
            null, "", " ", "localhost", "sni", "1.2.3.4", "93.184.216.34", "2001:4860:4860::8888",
            "[2001:4860:4860::8888]", "sni.sample.org.", ".sni.sample.org", "-sni.sample.org",
            "sni-.sample.org", "sni_local.sample.org", "sni.sample.org:443", "https://sni.sample.org",
            "sni.sample.org/x", "sni.sample.org\n", "sni.sample.invalid", "sni.example.com",
            "sni.localhost", "xn--a.sample.org", "节点.sample.org", new string('a', 64) + ".sample.org"
        })
            Bad(sni: sni);

        Assert.Equal("sni.sample.org", Make(sni: "sni.sample.org").Sni);
        Assert.Equal("xn--fiqs8s.org", Make(sni: "xn--fiqs8s.org").Sni);
    }

    [Fact]
    public void PortMustBeStrictDecimalInRange()
    {
        foreach (var port in new[]
        {
            null, "", " ", "0", "00", "01", "080", "65536", "99999", "-1", "+1", " 443", "443 ",
            "44a", "4.3", "443\n", "６５５３５", "655350", "99999999999999999999"
        })
            Bad(port: port);

        Assert.Equal(1, Make(port: "1").Port);
        Assert.Equal(65535, Make(port: "65535").Port);
    }

    [Fact]
    public void CredentialsAreNotTrimmedAndRejectControlOrOversize()
    {
        foreach (var auth in new[]
        {
            null, "", " ", "  ", "a\nb", "a\r\nb", "a\tb", "a\u0000b", "a\u2028b",
            new string('x', 513)
        })
            Bad(auth: auth);
        Assert.Equal(new string('x', 512), Make(auth: new string('x', 512)).Auth);
        Assert.Equal(" spaced auth ", Make(auth: " spaced auth ").Auth);

        foreach (var obfs in new[]
        {
            null, " ", "  ", "a\nb", "a\rb", "a\tb", "a\u0000b", "a\u2028b", new string('x', 513)
        })
            Bad(obfs: obfs);
        Assert.Equal("", Make(obfs: "").Obfs);
        Assert.Equal(new string('x', 512), Make(obfs: new string('x', 512)).Obfs);
        Assert.Equal("obfs pass", Make(obfs: "obfs pass").Obfs);
        Assert.Equal(" spaced obfs ", Make(obfs: " spaced obfs ").Obfs);
    }

    [Fact]
    public void ErrorsNeverEchoInputOrParameterNames()
    {
        const string secret = "secret-input-123";
        var ex = Assert.Throws<ArgumentException>(() =>
            PersonalNode.Create(secret, secret, secret, secret, secret, secret));
        Assert.DoesNotContain(secret, ex.Message);
        Assert.Null(ex.ParamName);
        Assert.All(ex.Message, c => Assert.InRange(c, '\u4e00', '\u9fff'));

        var authEx = Assert.Throws<ArgumentException>(() => Make(auth: "bad\nsecret"));
        Assert.DoesNotContain("secret", authEx.Message);
    }
}
