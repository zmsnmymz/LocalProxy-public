using DshProxy.Core;
using DshProxy.Runtime;
using Jint;
using Xunit;
namespace DshProxy.Specs;

public class PacPlanTests
{
    static readonly Policy Policy=Samples.Load();
    static readonly Block[] Blocks=[new("deny.bilibili.com","suffix"),new("exact.invalid","exact")];
    [Theory]
    [InlineData("API.OpenAi.com.","dedicated")]
    [InlineData("auth0.com","dedicated")]
    [InlineData("openai.com.other.invalid","general")]
    [InlineData("store.steampowered.com","general")]
    [InlineData("steamcommunity.com","general")]
    [InlineData("cm.steamserver.net","native")]
    [InlineData("a.steamcontent.com","native")]
    [InlineData("nested.xz.pphimalayanrt.com","native")]
    [InlineData("dl.steam.clngaa.com","native")]
    [InlineData("www.qq.com","native")]
    [InlineData("unknown.invalid","general")]
    [InlineData("10.1.1.1.invalid","general")]
    [InlineData("localhost.other.invalid","general")]
    [InlineData("127.0.0.1","native")]
    [InlineData("192.168.1.1","native")]
    [InlineData("192.0.2.40","general")]
    [InlineData("[::1]","native")]
    [InlineData("[::ffff:192.168.1.1]","native")]
    [InlineData("[2001:db8::ff]","general")]
    [InlineData("[fc00::1]","native")]
    [InlineData("[fe80::3]","native")]
    [InlineData("sub.deny.bilibili.com","refuse")]
    [InlineData("exact.invalid","refuse")]
    [InlineData("x.exact.invalid","general")]
    [InlineData("goog","refuse")]
    [InlineData("127.1","refuse")]
    [InlineData("10.1.02.3","refuse")]
    [InlineData("host@evil.invalid","refuse")]
    public void Decisions(string name,string expected)=>Assert.Equal(expected,PacPlan.Decide(Policy,name,Blocks).Action);

    [Fact]
    public void EmittedBranchesAndIndependentDecisions(){
        string script=PacPlan.Candidate(Policy,31001,31002,31003,Blocks);
        Assert.DoesNotContain("; DIRECT",script);
        Assert.DoesNotContain("192.0.2.40",script);
        var engine=new Engine(o=>o.MaxStatements(50000).LimitRecursion(48).TimeoutInterval(TimeSpan.FromSeconds(1)));
        engine.Execute("function dnsDomainIs(h,d){return h.length>=d.length && h.slice(-d.length)===d;}");
        engine.Execute(script);
        foreach(var h in Policy.Rules.SelectMany(x=>x.Domains).SelectMany(d=>new[]{d,"child."+d}).Concat(
            ["192.0.2.40","[::1]","[2001:db8::ff]","[::ffff:192.168.1.1]","x.deny.bilibili.com","exact.invalid","bad host","10.0.0.1.other.invalid","bad.internal"])){
            var want=PacPlan.Decide(Policy,h,Blocks).Action switch{
                "native"=>"DIRECT","general"=>"PROXY 127.0.0.1:31001","dedicated"=>"PROXY 127.0.0.1:31002",
                "refuse"=>"PROXY 127.0.0.1:31003",_=>throw new InvalidOperationException()};
            Assert.Equal(want,engine.Invoke("FindProxyForURL","https://probe.invalid/",h).AsString());
        }
    }
    [Fact]
    public void NoFallbackOrProtectionOverride(){
        Assert.Throws<InvalidDataException>(()=>PacPlan.Candidate(Policy,31001,31002,31003,[new("openai.com","suffix")]));
        Assert.Throws<InvalidDataException>(()=>PacPlan.Candidate(Policy,31001,31002,31003,[new("domain.invalid","unsupported")]));
        Assert.Throws<InvalidDataException>(()=>PacPlan.Candidate(Policy,9,31002,31003,[]));
        Assert.Throws<InvalidDataException>(()=>PacPlan.Candidate(Policy,31002,31002,31003,[]));
    }
}
