using System.Text;
using System.Text.Json;
using DshProxy.Core;
using DshProxy.Runtime;
using Jint;
using Xunit;

namespace DshProxy.Specs;

public sealed class StaticPacTests
{
    const string Marker = "host = host.toLowerCase();";
    const string Overlay = """
        {"schema":1,"rules":[
          {"match":"exact","host":"asset.example.test","desktop":"F","phone":"D"},
          {"match":"suffix","host":"example.test","desktop":"D","phone":"F"},
          {"match":"suffix","host":"cn","desktop":"D","phone":"F"}]}
        """;

    static Engine Pac(bool phone = false, bool injected = false, string? overlay = null)
    {
        string text = overlay == null ? StaticPac.Compile(49191) : StaticPac.Compile(49191,Encoding.UTF8.GetBytes(overlay));
        if (phone) text=text.Replace("PROXY 127.0.0.1:49191","PROXY 192.0.2.25:49191");
        if (injected) text=text.Replace(Marker,Marker+"\n  return DIRECT;");
        return new Engine(o=>o.LimitRecursion(32)).Execute(text);
    }
    static void Check(Engine js,string host,string verdict,bool phone=false)
    {
        string proxy = phone ? "PROXY 192.0.2.25:49191" : "PROXY 127.0.0.1:49191";
        string expected = verdict switch {"D"=>"DIRECT","P"=>proxy,"F"=>proxy+"; DIRECT",_=>throw new InvalidDataException()};
        Assert.Equal(expected,js.Invoke("FindProxyForURL","https://case.invalid/",host).AsString());
    }

    [Theory]
    [InlineData(int.MinValue)]
    [InlineData(-1)]
    [InlineData(0)]
    [InlineData(1023)]
    [InlineData(65536)]
    [InlineData(int.MaxValue)]
    public void PortLimit(int port) => Assert.Throws<ArgumentOutOfRangeException>(()=>StaticPac.Compile(port));

    [Theory]
    [InlineData(1024)]
    [InlineData(49191)]
    [InlineData(65535)]
    public void ByteContract(int port)
    {
        string pac=StaticPac.Compile(port);
        Assert.Equal(pac,StaticPac.Compile(port));
        Assert.Equal(pac,StaticPac.Compile(port,"""{"schema":1,"rules":[]}"""u8.ToArray()));
        Assert.Equal(2,pac.Split($"PROXY 127.0.0.1:{port}").Length);
        Assert.Equal(2,pac.Split(Marker).Length);
        Assert.DoesNotContain('\r',pac);
        Assert.DoesNotContain('\ufeff',pac);
        Assert.EndsWith("\n",pac);
        Assert.All(Policy.Protected, d=>Assert.Contains(d,pac));
        foreach(string s in new[]{"192.0.2.1:1","192.0.2.25","dnsResolve","isResolvable","myIpAddress","isInNet",
            "http:","https:","password","@","Date(","eval("}) Assert.DoesNotContain(s,pac,StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void PublicRulesAndExactSubdomains(bool phone)
    {
        var p=Samples.Load();
        Assert.Equal(p.Version(Mode.Compatible),StaticPac.PolicyVersion);
        using var js=Pac(phone);
        foreach(var d in p.Rules.SelectMany(r=>r.Domains).Distinct())
        foreach(string h in new[]{d,"child."+d}) {
            var r=p.Match(Host.Parse(h));
            Check(js,h.ToUpperInvariant()+".",h.Contains('.')?(phone?r.Phone:r.Desktop).ToString():"D",phone);
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void OverrideOrderAndCnFallback(bool phone)
    {
        using var js=Pac(phone,false,Overlay);
        Check(js,"a.cn",phone?"F":"D",phone);
        Check(js,"files.steam.nsclouds.cn",phone?"F":"D",phone);
        Check(js,"qq.com.cn","D",phone);
        Check(js,"example.test",phone?"F":"D",phone);
        Check(js,"asset.example.test",phone?"D":"F",phone);
        Check(js,"child.asset.example.test",phone?"F":"D",phone);
        Check(js,"badexample.test","F",phone);
        Check(js,"notcn","D",phone);
        Check(js,"a.notcn","F",phone);
    }

    [Fact]
    public void ProtectionPrecedesCompatibilityCode()
    {
        using var js=Pac(false,true,Overlay);
        foreach(string suffix in new[]{"chatgpt.com","openai.com","oaistatic.com","oaiusercontent.com","auth0.com","sora.com"}){
            Check(js,suffix,"P");
            Check(js,"A."+suffix.ToUpperInvariant()+".:443","P");
            Check(js,suffix+".invalid","D");
        }
        Check(js,"192.0.2.10","D");
    }

    [Fact]
    public void HostSyntaxNeverUsesAnExternalDenyProxy()
    {
        using var js=Pac();
        foreach(var host in new[]{""," ","172.16.00.1","167772161","127.1","0x7f.1","127.0.0.256","[::1","[::1]:0","[]","[2001:::3]","::ffff:10.0.0.01","::1%1",
            "name..test","-asset.test","a_b","openai.com..","api.openai.com:65536","[localhost]", "127.0.0.1:00000"}) Check(js,host,"P");
        foreach(var host in new[]{"10.foo.test","127.fake.test","192.168.lan.invalid","172.16.1.1.example","172.15.1.2","172.32.1.2",
            "openai.com.invalid","badopenai.com","[2001:db8::10]","::ffff:c000:201"}) Check(js,host,"F");
        foreach(var host in new[]{"[::1]","[fc00::1]","[fdff::1]","[fe80::1]:443","[::ffff:192.168.1.9]","::ffff:7f00:1","printer",
            "printer.local.","printer.lan","10.2.3.4","127.0.0.2","169.254.1.1","192.168.255.254"}) Check(js,host,"D");
        for(int i=16;i<=31;i++) Check(js,$"172.{i}.0.1","D");
    }

    [Theory]
    [InlineData("[2001:0DB8:0000:0000:0000:0000:0000:0071]", "2001:db8::71")]
    [InlineData("2001:db8:0:0:0:0:0:71", "2001:db8::71")]
    [InlineData("[2001:db8::71]:443", "2001:db8::71")]
    [InlineData("2001:db8:0:0:1:0:0:2", "2001:db8::1:0:0:2")]
    [InlineData("2001:db8:0:1:2:3:4:5", "2001:db8:0:1:2:3:4:5")]
    [InlineData("2001:db8:0:0:3:0:0:0", "2001:db8:0:0:3::")]
    [InlineData("0:0:0:0:0:0:0:0", "::")]
    [InlineData("0:0:0:0:0:0:0:1", "::1")]
    [InlineData("[::ffff:c000:0247]", "192.0.2.71")]
    [InlineData("[0:0:0:0:0:FFFF:192.168.1.71]", "192.168.1.71")]
    public void CanonicalHostAtAnchor(string host,string expected)
    {
        using var js=new Engine();
        js.Execute(StaticPac.Compile(1024).Replace(Marker,Marker+"\n return host;"));
        Assert.Equal(expected,js.Invoke("FindProxyForURL","https://case.invalid/",host).AsString());
    }

    [Fact]
    public void SyntheticDeadlineAppliesOnlyToOneAddress()
    {
        using var js=new Engine();
        string sample = Marker + "\n if (host === '2001:db8::71' && sampleTime < 50) return DIRECT;";
        js.Execute(StaticPac.Compile(49191).Replace(Marker,sample));
        js.SetValue("sampleTime",49);
        foreach(string h in new[]{"[2001:db8::71]","[2001:db8:0:0:0:0:0:71]","[2001:0DB8:0000:0000:0000:0000:0000:0071]"})
            Check(js,h,"D");
        Check(js,"[2001:db8::72]","F");
        js.SetValue("sampleTime",50);
        Check(js,"[2001:db8::71]","F");
        using var phone=Pac(true);
        Check(phone,"[2001:db8::71]","F",true);
    }

    static object Extension(string name,string match="suffix",string d="D",string p="F") => new{match,host=name,desktop=d,phone=p};
    static byte[] Encode(params object[] rules) => JsonSerializer.SerializeToUtf8Bytes(new{schema=1,rules});
    static void Invalid(byte[] data)
    {
        var err=Record.Exception(()=>StaticPac.Compile(1080,data));
        Assert.True(err is InvalidDataException or JsonException);
    }

    [Theory]
    [InlineData("openai.com")]
    [InlineData("sub.chatgpt.com")]
    [InlineData("ASSET.example")]
    [InlineData("example.test.")]
    [InlineData("example.test:8080")]
    [InlineData("bad.domain/")]
    [InlineData("*.example.test")]
    [InlineData("uk")]
    [InlineData("com")]
    [InlineData("foo.local")]
    [InlineData("foo.lan")]
    [InlineData("serv.home.arpa")]
    [InlineData("a.internal")]
    [InlineData("10.0.0.1")]
    [InlineData("127.1")]
    [InlineData("0x7f.1")]
    [InlineData("[2001:db8::1]")]
    [InlineData("user@site.test")]
    [InlineData("a..test")]
    [InlineData("bad_.test")]
    [InlineData("x.test\n")]
    [InlineData("示例.test")]
    public void RejectNoncanonicalOrReserved(string host) => Invalid(Encode(Extension(host)));

    [Fact]
    public void RejectIntersectingAndShadowedRules()
    {
        foreach(string suffix in Policy.Protected)
        foreach(string type in new[]{"suffix","exact"}){
            Invalid(Encode(Extension(suffix,type)));
            Invalid(Encode(Extension("a."+suffix,type,"F","D")));
        }
        Invalid(Encode(Extension("cn","exact")));
        Invalid(Encode(Extension("cn"),Extension("a.test")));
        Invalid(Encode(Extension("a.test"),Extension("a.test","exact")));
        Invalid(Encode(Extension("a.test"),Extension("b.a.test")));
        Invalid(Encode(Extension("a.test","exact"),Extension("a.test","exact")));
        Invalid(Encode(Extension("a.test","regex")));
        Invalid(Encode(Extension("a.test","exact","P")));
        Invalid(Encode(Extension("a.test","exact","D","DIRECT")));
    }

    [Fact]
    public void StrictJson()
    {
        foreach(string bad in new[]{"","[]","{}","null","false","{\"schema\":1,\"rules\":{},\"secret\":0}",
            "{\"schema\":1,\"schema\":1,\"rules\":[]}","{\"schema\":1,\"rules\":[],\"tag\":1}",
            "{\"schema\":1,\"rules\":[null]}","{\"schema\":1,\"rules\":[{\"host\":\"a.test\",\"host\":\"b.test\",\"match\":\"suffix\",\"desktop\":\"D\",\"phone\":\"F\"}]}",
            "{\"schema\":1,\"rules\":[{\"host\":\"a.test\",\"match\":\"suffix\",\"desktop\":\"D\",\"phone\":\"F\",\"port\":80}]}",
            "{\"schema\":\"1\",\"rules\":[]}","{\"schema\":1,\"rules\":[]}{}","{\"schema\":1,\"rules\":[],}"})
            Invalid(Encoding.UTF8.GetBytes(bad));
    }

    [Fact]
    public void Limits()
    {
        var all=Enumerable.Range(0,257).Select(i=>Extension($"host{i}.test")).ToArray();
        Assert.NotEmpty(StaticPac.Compile(1080,Encode(all[..256])));
        Invalid(Encode(all));
        var padded=Encoding.UTF8.GetBytes("{\"schema\":1,\"rules\":[]}".PadRight(65536));
        Assert.NotEmpty(StaticPac.Compile(1080,padded));
        Invalid([..padded,32]);
    }
}
