using System.Text.Json;
using DshProxy.Core;
using DshProxy.Runtime;
using Xunit;

namespace DshProxy.Specs;

public sealed class GameAgeTests
{
    static readonly Policy policy=Samples.Load();
    static readonly DateTimeOffset Stamp=new(2026,1,1,14,32,8,TimeSpan.Zero);
    const string GameRule="((OR,((SrcIPCIDR,127.0.0.1/32)||(SrcIPCIDR,::1/128)))&&(RuleSet,uu-session))";
    static JsonElement Json(string s)=>JsonSerializer.Deserialize<JsonElement>(s);
    static Flow Wt(string code="WT",bool verified=true,int count=1)=>
        new Flow("战争雷霆","程序名推测","本地直连","游戏会话规则","未知",Difference.Insufficient,count)
            {Code=code,VerifiedGameBypass=verified};
    static LiveSample Sample(bool? detected,Flow[] flows,DateTimeOffset? captured=null,long stampMs=1000,DateTimeOffset? sampled=null){
        var at=sampled??Stamp;
        return new LiveSample(at,"模拟",false,null,new(captured??at,"","","",[]){UuDetected=detected},
            new(flows,[],[],[],0,0,0,0,flows.Length),null,"",null){StampMs=stampMs};
    }

    [Theory]
    [InlineData(65000,true)]
    [InlineData(65001,false)]
    public void ProcessAgeBoundaryIs65000And65001(int ms,bool fresh){
        var sample=Sample(true,[Wt()],captured:Stamp.AddMilliseconds(-ms),stampMs:1000);
        var card=GameCard.FromSample(sample,1000);
        Assert.Equal(fresh,card.Facts[0].Supported);
        Assert.Equal(fresh?"已打开":"未知",card.Facts[0].Value);
        // Process evidence may expire while the fresh connection frame is still retained.
        Assert.True(card.Facts[2].Supported);
    }

    [Fact]
    public void ProcessAgeAddsDisplayElapsedToSampledCaptured(){
        var sample=Sample(true,[Wt()],captured:Stamp.AddMilliseconds(-59000),stampMs:1000);
        var baseline=GameCard.FromSample(sample,1000);
        Assert.True(baseline.Facts[0].Supported);
        Assert.True(baseline.Facts[2].Supported);
        var expired=GameCard.FromSample(sample,13000);
        Assert.False(expired.Facts[0].Supported);
        Assert.Equal("未知",expired.Facts[0].Value);
        Assert.True(expired.Facts[2].Supported);
        Assert.NotNull(GameCard.FreshView(sample,13000));
    }

    [Theory]
    [InlineData(15000,true)]
    [InlineData(15001,false)]
    public void FrameAgeBoundaryIs15000And15001(int elapsed,bool fresh){
        var sample=Sample(true,[Wt()],stampMs:1000);
        var now=1000+elapsed;
        var card=GameCard.FromSample(sample,now);
        Assert.Equal(fresh,GameCard.FreshView(sample,now)!=null);
        Assert.Equal(fresh,card.Facts[2].Supported);
        if(!fresh){
            Assert.Contains("过期",card.Hint);
            Assert.Equal("无记录",card.Facts[3].Stamp);
            Assert.All(card.Facts,f=>Assert.False(f.Supported));
        }
    }

    [Fact]
    public void EmptySampleHasNoBypassAndKeepsFreshEmptyView(){
        var missing=GameCard.FromSample(null);
        Assert.All(missing.Facts,x=>Assert.False(x.Supported));
        Assert.Equal("未知",missing.Facts[2].Value);
        var empty=Sample(false,[]);
        Assert.All(GameCard.FromSample(empty,1000).Facts,x=>Assert.False(x.Supported));
        Assert.NotNull(GameCard.FreshView(empty,1000));
        var noSnapshot=Sample(false,[]) with {Snapshot=null};
        Assert.All(GameCard.FromSample(noSnapshot,1000).Facts,x=>Assert.False(x.Supported));
    }

    [Fact]
    public void BackwardsDisplayClockDropsWholeFreshPage(){
        var sample=Sample(true,[Wt()],stampMs:1000);
        Assert.Null(GameCard.FreshView(sample,999));
        var card=GameCard.FromSample(sample,999);
        Assert.All(card.Facts,f=>Assert.False(f.Supported));
        Assert.Contains("过期",card.Hint);
        Assert.Equal("无记录",card.Facts[3].Stamp);
    }

    [Fact]
    public void ProjectedGameRuleSetsVerifiedBypassAndCardIgnoresLabelText(){
        var catalog=Catalog.Read(new(),Json("{\"rules\":[{\"type\":\"AND\",\"payload\":\""+GameRule+
            "\",\"proxy\":\"DIRECT\"}]}"));
        catalog.SetGroups(Json("""{"proxies":[{"name":"G","all":["DIRECT"],"now":"DIRECT"}]}"""));
        static string Conn(string host,string process,string rule,string payload,string chains)=>
            "{\"metadata\":{\"host\":\""+host+"\",\"process\":\""+process+"\"},\"chains\":"+chains+
            ",\"rule\":\""+rule+"\",\"rulePayload\":\""+payload+"\"}";
        string[] rows=[
            Conn("warthunder.com","aces.exe","AND",GameRule,"[\"DIRECT\"]"),
            Conn("auth.gaijinent.com","aces.exe","AND",GameRule,"[\"DIRECT\"]"),
            Conn("yugioh-masterduel.konami.net","aces.exe","AND",GameRule,"[\"DIRECT\"]"),
            Conn("warthunder.com","aces.exe","ProcessName","","[\"DIRECT\"]"),
            Conn("warthunder.com","aces.exe","AND",GameRule,"[\"G\",\"DIRECT\"]")];
        var view=catalog.Project(policy,Json("{\"downloadTotal\":0,\"uploadTotal\":0,\"connections\":["+
            string.Join(",",rows)+"]}"),default);

        var wt=Assert.Single(view.Apps,f=>f.Code=="WT"&&f.VerifiedGameBypass);
        Assert.Equal("游戏会话规则",wt.SourceRule);
        var auth=Assert.Single(view.Apps,f=>f.Code=="WT-AUTH"&&f.VerifiedGameBypass);
        Assert.Equal("游戏会话规则",auth.SourceRule);
        Assert.Contains(view.Apps,f=>f.Code=="MD"&&f.VerifiedGameBypass);
        Assert.Contains(view.Apps,f=>f.Code=="WT"&&!f.VerifiedGameBypass&&f.SourceRule=="游戏会话规则");
        Assert.Equal(2,view.Apps.Where(f=>f.VerifiedGameBypass).Sum(f=>f.Code is "WT" or "WT-AUTH"?f.Count:0));

        var sample=new LiveSample(Stamp,"模拟",false,null,new(Stamp,"","","",[]){UuDetected=true},
            view,null,"",null){StampMs=1000};
        var card=GameCard.FromSample(sample,1000);
        Assert.True(card.Facts[2].Supported);
        Assert.Equal("2 条命中",card.Facts[2].Value);

        var renamed=view with {Apps=view.Apps.Select(f=>f with{SourceRule="改写来源",Path="改写线路"}).ToArray()};
        var renamedCard=GameCard.FromSample(sample with{Snapshot=renamed},1000);
        Assert.True(renamedCard.Facts[2].Supported);
        Assert.Equal("2 条命中",renamedCard.Facts[2].Value);

        var nonWt=view with{Apps=view.Apps.Select(f=>f with{Code="MD"}).ToArray()};
        var nonWtCard=GameCard.FromSample(sample with{Snapshot=nonWt},1000);
        Assert.False(nonWtCard.Facts[2].Supported);
        Assert.Equal("未知",nonWtCard.Facts[2].Value);

        var textOnly=Sample(false,[Wt(verified:false)]);
        var textCard=GameCard.FromSample(textOnly,1000);
        Assert.False(textCard.Facts[2].Supported);
        Assert.Equal("未知",textCard.Facts[2].Value);
    }
}
