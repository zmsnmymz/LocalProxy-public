using DshProxy.Core;
using DshProxy.Runtime;
using Xunit;

namespace DshProxy.Specs;
public class IndependentTests
{
    static readonly Policy P=Samples.Load();
    static IndependentInput Known(string domain)=>new(Host.Parse(domain),AppIdentity.OrdinaryVerified,SiteFixture.Pinned,AddressProof.RegionalMiss);
    static Candidate Pick(IndependentInput input)=>Independent.Decide(P,input);
    [Fact] public void SyntheticHistoryIsNotEvidence(){
        var list=SyntheticBaseline.Cases().ToList();
        Assert.Equal(53,list.Count);
        Assert.Equal(25,list.Count(x=>x.PriorKind=="域名后缀"));
        Assert.Equal(20,list.Count(x=>x.PriorKind=="最终兜底"));
        Assert.Equal(8,list.Count(x=>x.PriorKind=="站点库"));
        Assert.Equal(25,list.Count(c=>SyntheticBaseline.Evaluate(P,c).Result==Difference.Same));
        Assert.Equal(28,list.Count(c=>SyntheticBaseline.Evaluate(P,c).Result==Difference.Insufficient));
        foreach(var c in list){
            var orig=SyntheticBaseline.Evaluate(P,c);
            var flip=SyntheticBaseline.Evaluate(P,c with{PriorKind="无关",PriorExit=Route.Download});
            Assert.Equal(orig.Candidate,flip.Candidate);
            Assert.Equal(orig.Candidate.Certain?Difference.Unexplained:Difference.Insufficient,flip.Result);
        }
    }
    [Theory]
    [InlineData("auth.openai.com","AI",Route.Dedicated)]
    [InlineData("chatgpt.com","AI",Route.Dedicated)]
    [InlineData("store.steampowered.com","STORE",Route.General)]
    [InlineData("steamcommunity.com","COMMUNITY",Route.General)]
    [InlineData("warthunder.com","WT",Route.Direct)]
    [InlineData("auth.gaijinent.com","WT-AUTH",Route.Direct)]
    [InlineData("dl.steam.clngaa.com","DL-EDGE",Route.General)]
    [InlineData("a.dl.steam.clngaa.com","DL",Route.General)]
    [InlineData("d2z2594camlaoa.cloudfront.net","MD-ASSET",Route.Direct)]
    [InlineData("downloadcommon.limbuscompanycdn.org","LIMBUS-DL",Route.Download)]
    [InlineData("keep.sites.invalid","LAB-SITE",Route.General)]
    [InlineData("x.keep.sites.invalid","LAB-SITE",Route.Direct)]
    [InlineData("notsites.invalid","LAB-LAST",Route.General)]
    [InlineData("safe.invalid","LAB-LAST",Route.General)]
    [InlineData("bilibili.com","?",Route.Unknown)]
    [InlineData("203.0.113.7","?",Route.Unknown)]
    [InlineData("2001:db8::1","?",Route.Unknown)]
    [InlineData("","?",Route.Unknown)]
    [InlineData("bad host","?",Route.Unknown)]
    [InlineData("example.org","?",Route.Unknown)]
    public void OrderAndScope(string host,string code,Route exit){
        var actual=Pick(Known(host));
        Assert.Equal(code,actual.Code);Assert.Equal(exit,actual.Exit);
    }
    [Fact] public void AllExclusionsAreRequired(){
        var input=Known("unknown.invalid");
        var db=SiteFixture.Pinned;
        Assert.True(db.Trusted);
        foreach(var proof in new SiteFixture?[]{null,db with{Version="v1"},db with{Semantics="substring"},db with{Content=db.Content+"x"}})
            Assert.False(Pick(input with{Sites=proof}).Certain);
        Assert.False(Pick(input with{Identity=AppIdentity.Missing}).Certain);
        Assert.False(Pick(input with{Identity=AppIdentity.DownloaderVerified}).Certain);
        Assert.False(Pick(input with{Address=AddressProof.Missing}).Certain);
        Assert.False(Pick(input with{Address=AddressProof.Conflict}).Certain);
        Assert.Equal(Route.Direct,Pick(input with{Address=AddressProof.RegionalHit}).Exit);
        var dl=Known("a.fetch.invalid");
        Assert.Equal(Route.Download,Pick(dl with{Identity=AppIdentity.DownloaderVerified}).Exit);
        Assert.False(Pick(dl with{Identity=AppIdentity.Missing}).Certain);
        Assert.Equal("LAB-LAST",Pick(dl).Code);
        Assert.Equal(Route.Dedicated,Pick(Known("api.openai.com") with{Identity=AppIdentity.DownloaderVerified,Address=AddressProof.RegionalHit}).Exit);
    }
    [Fact] public void NoSilentFallbackOrCrossEpochReceipt(){
        var trial=new LineTrial(Pick(Known("chatgpt.com")));
        Assert.Equal("A",trial.Begin(true,true));
        Assert.Throws<InvalidOperationException>(()=>trial.Begin(true,false));
        Assert.False(trial.Confirm(1,"B"));Assert.Null(trial.Committed);
        Assert.True(trial.Confirm(1,"A"));Assert.False(trial.Confirm(1,"A"));
        Assert.Equal("B",trial.Begin(false,true));
        Assert.False(trial.Confirm(1,"B"));Assert.False(trial.Confirm(2,null));
        Assert.Equal("A",trial.Compensate(2));
        Assert.False(trial.Confirm(2,"B"));Assert.True(trial.Confirm(3,"A"));
        Assert.Null(trial.Begin(false,false));Assert.True(trial.Blocked);
        Assert.False(trial.Confirm(4,"A"));
        Assert.Throws<InvalidOperationException>(()=>trial.Begin(true,true));
    }
    [Fact] public void NoLastGoodMeansBlock(){
        var t=new LineTrial(Pick(Known("chatgpt.com")));
        t.Begin(true,true);Assert.Null(t.Compensate(1));Assert.True(t.Blocked);
        var x=new LineTrial(Pick(new(default)));
        Assert.Null(x.Begin(true,true));Assert.True(x.Blocked);
    }
    [Theory]
    [InlineData("store.steampowered.com")]
    [InlineData("steamcommunity.com")]
    [InlineData("api.openai.com")]
    [InlineData("auth.openai.com")]
    [InlineData("chatgpt.com")]
    public void WarThunderRelayDoesNotCaptureServices(string host){
        var lease=new Lease(UuState.Active,"1-WT-A","WT",8,new HashSet<Host>{Host.Parse("192.0.2.1:443")},0);
        Assert.True(lease.WouldYield(4,"1-WT-A","WT",Entry.Explicit,"192.0.2.1:443"));
        Assert.False(lease.WouldYield(4,"1-WT-A","WT",Entry.Explicit,host+":443"));
        Assert.True(Pick(Known(host)).Exit is Route.Dedicated or Route.General);
    }
}
