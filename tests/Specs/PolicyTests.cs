using DshProxy.Core;
using DshProxy.Runtime;
using System.Text.Json.Nodes;
using Xunit;

namespace DshProxy.Specs;

public sealed class PolicyTests
{
    static readonly Policy P=Samples.Load();
    readonly Router router=new(P);
    [Fact]
    public void A01_LiteralGroupsAndAria2()
    {
        var rows=Comparison.Explicit(P).Split('\n',StringSplitOptions.RemoveEmptyEntries).Skip(1).ToArray();
        Assert.Equal(167,rows.Length);
        Assert.Equal(166,rows.Count(x=>x.Contains(",一致,")));
        Assert.Single(rows,x=>x.Contains(",预期修复,"));
        Assert.Equal("ARIA-GIT",router.Explain("github.com",Entry.Explicit,trustedDownloader:true).Id);
        Assert.Equal("AI",router.Explain("api.openai.com",Entry.Explicit,trustedDownloader:true).Id);
        Assert.Equal("STORE",router.Explain("store.steampowered.com",Entry.Explicit,trustedDownloader:true).Id);
    }
    [Fact]
    public void A01_Archived115Cells_AreDifferentFromGoals()
    {
        var cells=Comparison.Check(P);
        Assert.Equal(115,cells.Count);
        Assert.Equal(91,cells.Count(x=>x.Category=="一致"));
        Assert.Equal(24,cells.Count(x=>x.Category=="预期修复"));
        Assert.All(cells,x=>Assert.Equal(x.Goal,x.Actual));
        Assert.DoesNotContain(cells,x=>x.Category=="未解释偏差");
    }
    [Theory]
    [InlineData("api.OPENAI.com.:443", HostKind.Domain, Pac.P)]
    [InlineData("foo.chatgpt.com.", HostKind.Domain, Pac.P)]
    [InlineData("openai.com.other.invalid",HostKind.Domain,Pac.F)]
    [InlineData("notopenai.com",HostKind.Domain,Pac.F)]
    [InlineData("10.steampowered.com",HostKind.Domain,Pac.F)]
    [InlineData("127.example.com",HostKind.Domain,Pac.F)]
    [InlineData("192.168.0.3:3128",HostKind.Private,Pac.D)]
    [InlineData("172.15.0.1",HostKind.IPv4,Pac.F)]
    [InlineData("172.16.0.1",HostKind.Private,Pac.D)]
    [InlineData("172.32.0.1",HostKind.IPv4,Pac.F)]
    [InlineData("169.254.0.5",HostKind.LinkLocal,Pac.D)]
    [InlineData("[::1]:443",HostKind.Loopback,Pac.D)]
    [InlineData("2001:db8::3",HostKind.IPv6,Pac.F)]
    [InlineData("fe80::1",HostKind.LinkLocal,Pac.D)]
    [InlineData("[fd12:3456::abcd]",HostKind.Ula,Pac.D)]
    [InlineData("::ffff:192.168.1.1",HostKind.Private,Pac.D)]
    [InlineData("::ffff:7f00:1",HostKind.Loopback,Pac.D)]
    [InlineData("[::ffff:203.0.113.2]",HostKind.IPv4,Pac.F)]
    [InlineData("example.local",HostKind.Local,Pac.D)]
    [InlineData("localhost",HostKind.Local,Pac.D)]
    [InlineData("single",HostKind.Domain,Pac.F)]
    [InlineData("127.1",HostKind.Invalid,Pac.Invalid)]
    [InlineData("0177.0.0.1",HostKind.Invalid,Pac.Invalid)]
    [InlineData("0x7f000001",HostKind.Invalid,Pac.Invalid)]
    [InlineData("0xabc.0xdef",HostKind.Invalid,Pac.Invalid)]
    [InlineData("127.0.0.256",HostKind.Invalid,Pac.Invalid)]
    [InlineData("host:0",HostKind.Invalid,Pac.Invalid)]
    [InlineData("host:65536",HostKind.Invalid,Pac.Invalid)]
    [InlineData("host:",HostKind.Invalid,Pac.Invalid)]
    [InlineData("host..",HostKind.Invalid,Pac.Invalid)]
    [InlineData("2001::db8::1",HostKind.Invalid,Pac.Invalid)]
    [InlineData("[::1%3]",HostKind.Invalid,Pac.Invalid)]
    [InlineData("[::1]junk",HostKind.Invalid,Pac.Invalid)]
    [InlineData("[127.0.0.1]",HostKind.Invalid,Pac.Invalid)]
    [InlineData(" user@openai.com",HostKind.Invalid,Pac.Invalid)]
    [InlineData("https://example.invalid/",HostKind.Invalid,Pac.Invalid)]
    [InlineData("",HostKind.Invalid,Pac.Invalid)]
    public void M07_ClassifierAndJavascriptAgree(string raw,HostKind kind,Pac action)
    {
        var d=router.Explain(raw);
        Assert.Equal(kind,d.Input);
        Assert.Equal(action,d.Pac);
        var vm=new JsPac(Compiler.Script(P,Entry.Desktop,Mode.Compatible),Entry.Desktop);
        Assert.Equal(action,vm.Evaluate(raw));
    }

    [Fact]
    public void M06_ProtectedCannotFallThrough()
    {
        foreach(var domain in Policy.Protected)
        foreach(var client in Enum.GetValues<Entry>())
        foreach(var mode in Enum.GetValues<Mode>())
        foreach(var failure in Enum.GetValues<Failure>())
        {
            var d=router.Explain("x."+domain,client,mode,failure);
            Assert.Equal("AI",d.Id);
            Assert.False(d.CanFallback);
            Assert.Equal(failure==Failure.None ? Outcome.Dedicated : Outcome.Blocked,d.Result);
        }
    }
    [Theory]
    [InlineData("store.steampowered.com","STORE",Pac.F,Pac.F,Route.General)]
    [InlineData("steamcommunity.com","COMMUNITY",Pac.F,Pac.F,Route.General)]
    [InlineData("login.steampowered.com","LOGIN",Pac.F,Pac.F,Route.General)]
    [InlineData("cm.steamserver.net","CM",Pac.D,Pac.D,Route.General)]
    [InlineData("dl.steam.clngaa.com","DL-EDGE",Pac.D,Pac.F,Route.General)]
    [InlineData("steamcdn-a.akamaihd.net","CDN",Pac.F,Pac.F,Route.General)]
    [InlineData("cdn.battleye.com","BE-CDN",Pac.F,Pac.D,Route.General)]
    [InlineData("battleye.com","BE",Pac.D,Pac.D,Route.Direct)]
    [InlineData("downloadcommon.limbuscompanycdn.org","LIMBUS-DL",Pac.D,Pac.D,Route.Download)]
    [InlineData("api.bilibili.com","BILI-API",Pac.D,Pac.D,Route.Direct)]
    [InlineData("www.bilibili.com","BILI",Pac.D,Pac.D,Route.Regional)]
    [InlineData("warthunder.com","WT",Pac.D,Pac.D,Route.Direct)]
    [InlineData("auth.gaijinent.com","WT-AUTH",Pac.F,Pac.F,Route.Direct)]
    [InlineData("yugioh-masterduel.konami.net","MD",Pac.D,Pac.D,Route.Direct)]
    [InlineData("d2z2594camlaoa.cloudfront.net","MD-ASSET",Pac.D,Pac.D,Route.Direct)]
    [InlineData("x.epicgames.com","GAMES",Pac.D,Pac.D,Route.Direct)]
    public void A01_EntrancesRemainDistinct(string target,string id,Pac desktop,Pac phone,Route explicitRoute)
    {
        var x=router.Explain(target,Entry.Explicit);
        Assert.Equal(Pac.Skip,x.Pac);
        Assert.Equal(id,x.Id);
        Assert.Equal(explicitRoute,x.Core);
        Assert.Equal(desktop,router.Explain(target).Pac);
        Assert.Equal(phone,router.Explain(target,Entry.Phone).Pac);
    }

    [Fact]
    public void M08_IndependentSteamFailures()
    {
        foreach(var h in new[]{"store.steampowered.com","steamcommunity.com"})
        foreach(var f in new[]{Failure.Local,Failure.Upstream})
        {
            Assert.Equal(Outcome.Direct,router.Explain(h,failure:f).Result);
            Assert.Equal(Outcome.Blocked,router.Explain(h,mode:Mode.Strict,failure:f).Result);
            Assert.Equal(Outcome.Blocked,router.Explain(h,Entry.Explicit,Mode.Strict,f).Result);
            Assert.Equal(f==Failure.Local?Outcome.Blocked:Outcome.Direct,router.Explain(h,Entry.Explicit,Mode.Compatible,f).Result);
        }
    }
    [Fact]
    public void M10_RealParserAndContractRejectCorruptPac()
    {
        var b=Bundle.Build(P,Mode.Compatible);
        var invalid="function FindProxyForURL(url,host){var x=;return 'PROXY 192.0.2.1:1';}";
        Assert.Equal(invalid.Count(c=>c=='('),invalid.Count(c=>c==')'));
        var syntax=Record.Exception(()=>new JsPac(invalid,Entry.Desktop));
        Assert.NotNull(syntax);
        Assert.True(syntax.GetType().Name is "SyntaxErrorException" or "JavaScriptException" or "ParserException",syntax.ToString());
        Assert.ThrowsAny<Exception>(()=>new JsPac(b.Phone[..^15],Entry.Phone));
        Assert.Throws<InvalidDataException>(()=>JsPac.Verify(P,Entry.Desktop,Mode.Compatible,
            "function FindProxyForURL(url,host){return 'DIRECT';}"));
    }
    [Fact]
    public void Schema_ExplicitMigrationAndGuardrails()
    {
        var doc=JsonNode.Parse(Samples.Text("policy.json"))!;
        var first=doc["rules"]![0]!;
        first["desktop"]="F";
        Assert.Throws<InvalidDataException>(()=>Policy.Read(doc.ToJsonString()));
        doc["schema"]=1;
        foreach(var r in doc["rules"]!.AsArray())
        {
            r!["pac"]=r["phone"]!.GetValue<string>();
            r.AsObject().Remove("phone");
            r.AsObject().Remove("desktop");
        }
        var migrated=Policy.Read(doc.ToJsonString());
        Assert.Equal(2,migrated.Schema);
        Assert.All(migrated.Rules,r=>Assert.Equal(r.Phone,r.Desktop));
        doc["schema"]=99;
        Assert.Throws<InvalidDataException>(()=>Policy.Read(doc.ToJsonString()));
    }
}
