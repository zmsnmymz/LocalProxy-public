using DshProxy.Core;
using DshProxy.Runtime;
using Xunit;

namespace DshProxy.Specs;
public class AppPolicyTests
{
    static readonly Policy Source=Samples.Load();
    static readonly AppPolicy App=new(Source);
    [Theory]
    [InlineData("nested.dl.steam.clngaa.com","DL")]
    [InlineData("nested.st.dl.eccdnx.com","DL")]
    [InlineData("nested.xz.pphimalayanrt.com","DL-SUB")]
    [InlineData("steamcontent.com","DL")]
    [InlineData("nested.steamcontent.com","DL")]
    [InlineData("steamcontent.tm","DL")]
    [InlineData("nested.steamcontent.tm","DL")]
    [InlineData("st.dl.bscstorage.net","DL")]
    [InlineData("nested.st.dl.bscstorage.net","DL")]
    [InlineData("auth.gaijinent.com","WT-AUTH")]
    [InlineData("dl.steam.clngaa.com","DL-EDGE")]
    [InlineData("files.steam.nsclouds.cn","DL-CN")]
    [InlineData("xz.pphimalayanrt.com","DL-LOCAL")]
    [InlineData("steamconnect.net","CM")]
    [InlineData("www.bilibili.com","BILI")]
    [InlineData("www.baidu.com","REGION")]
    [InlineData("QQ.COM","CN")]
    [InlineData("warthunder.com","WT")]
    [InlineData("limbuscompanyapi.com","LIMBUS")]
    [InlineData("yugioh-masterduel.konami.net","MD")]
    [InlineData("game.riotgames.com","GAMES")]
    public void NativeBeforeTheEntry(string host,string rule){
        var v=App.Decide(host,[],false,false);
        Assert.Equal(rule,v.Rule);Assert.Equal("native",v.Action);
        Assert.Equal("reject",App.Decide(host,[new(host,"exact")],true,true).Action);
    }
    [Theory]
    [InlineData("store.steampowered.com")]
    [InlineData("steamcommunity.com")]
    [InlineData("cdn.battleye.com")]
    [InlineData("service.ai.invalid")]
    [InlineData("steamcontent.com.other.invalid")]
    [InlineData("unclassified.example")]
    [InlineData("chatgpt.com.other.example")]
    [InlineData("qq.com.evil.example")]
    [InlineData("other.cn")]
    public void ProxyOnly(string domain){
        Assert.Equal("general",App.Decide(domain,[],true,false).Action);
        Assert.Equal("reject",App.Decide(domain,[],false,true).Action);
        Assert.Equal("reject",App.Decide(domain,[new(domain,"exact")],true,true).Action);
    }
    [Theory]
    [InlineData("goog")]
    [InlineData("127.0.0.1")]
    [InlineData("https://qq.com")]
    [InlineData("example.com:443")]
    [InlineData("example.com.")]
    [InlineData("host.local")]
    [InlineData("https://chatgpt.com@qq.com")]
    [InlineData("127.1")]
    [InlineData("foo..qq.com")]
    [InlineData("::1")]
    [InlineData(null)]
    public void BadInput(string? domain)=>Assert.Equal("reject",App.Decide(domain,[],true,true).Action);

    [Fact]public void AllProtectedAndUnknownStayFailClosed(){
        foreach(var suffix in Policy.Protected){
            string s="Service."+suffix.ToUpperInvariant();
            Assert.Equal("dedicated",App.Decide(s,[],false,true).Action);
            Assert.Equal("reject",App.Decide(s,[],true,false).Action);
            Assert.Equal("reject",App.Decide(s,[new(suffix,"suffix")],true,true).Action);
        }
    }
    [Fact]public void DenyPrecedesNativeAndGeneralWithLabelBoundaries(){
        Block[] rules=[new("QQ.com","suffix"),new("test.example","suffix"),new("baidu.com","exact")];
        Assert.Equal("reject",App.Decide("HELP.qq.com",rules,true,true).Action);
        Assert.Equal("reject",App.Decide("foo.test.example",rules,true,true).Action);
        Assert.Equal("native",App.Decide("www.baidu.com",rules,true,true).Action);
        Assert.Equal("general",App.Decide("fakeqq.com",rules,true,true).Action);
        Assert.Equal("general",App.Decide("contest.example",rules,true,true).Action);
    }
    [Fact]public void AllPackagedRulesNeverSendNativeOrDeniedToProxy(){
        var gate=new ExplicitPolicy(Source,false);
        foreach(var h in Source.Rules.SelectMany(x=>x.Domains).SelectMany(n=>new[]{n,"nested."+n}).Distinct()){
            var decision=App.Decide(h,[],true,true);
            var r=Source.Match(Host.Parse(h));
            if(!ExplicitPolicy.Valid(h)){Assert.Equal("reject",decision.Action);continue;}
            Assert.Equal("reject",App.Decide(h,[new(h,"exact")],true,true).Action);
            if(r.Desktop==Pac.D||r.Core is Route.Direct or Route.Download||r.Id=="DL")
                Assert.Equal("native",decision.Action);
            else{
                Assert.NotEqual("reject",decision.Action);
                Assert.Equal(gate.Decide(h,[],true).Action,decision.Action);
            }
        }
    }
    [Theory]
    [InlineData("https://store.steampowered.com/",true)]
    [InlineData("HTTPS://Example.NET:443/doc?x=1",true)]
    [InlineData("https://cdn.steamcontent.com/download",true)]
    [InlineData("https://bad:input@example.com/",false)]
    [InlineData("https://example.com@openai.com",false)]
    [InlineData("https://qq.com\\@openai.com",false)]
    [InlineData("https://qq.com%2eopenai.com",false)]
    [InlineData("http://store.steampowered.com",false)]
    [InlineData("https://qq.com:80",false)]
    [InlineData("https://[::1]/",false)]
    [InlineData("https://example.com/#fragment",false)]
    [InlineData("https://example.com/\r\nHost: other.net",false)]
    [InlineData("https://127.0.0.1",false)]
    [InlineData("https://site.internal",false)]
    [InlineData("https://goog/",false)]
    public void OnlyCanonicalHttps(string url,bool allowed)=>Assert.Equal(allowed,AppPolicy.TryTarget(url,out _));

    [Fact]public void NoSyntheticAliasesInTheRealProfile(){
        var lab=new AppPolicy(Source,true);
        Assert.Equal("native",lab.Decide("www.bilibili.com.invalid",[],true,true).Action);
        Assert.Equal("general",App.Decide("www.bilibili.com.invalid",[],true,true).Action);
        Assert.Equal("dedicated",lab.Decide(ExplicitPolicy.Private,[],true,true).Action);
    }
}
