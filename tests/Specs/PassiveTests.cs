using DshProxy.Runtime;
using DshProxy.Core;
using System.Text.Json;
using Xunit;

namespace DshProxy.Specs;
public class PassiveTests
{
    static JsonElement Json(string s)=>JsonSerializer.Deserialize<JsonElement>(s);
    static Catalog Setup(){
        var c=Catalog.Read(new(),Json("""
        {"rules":[
            {"type":"DomainSuffix","payload":"openai.com","proxy":"synthetic-a"},
            {"type":"DomainSuffix","payload":"steamcommunity.com","proxy":"synthetic-b"},
            {"type":"Domain","payload":"d2z2594camlaoa.cloudfront.net","proxy":"secret.invalid"}]}
        """));
        c.SetGroups(Json("""
        {"proxies":[
           {"name":"synthetic-a","all":["group2"],"type":"Fallback","now":"group2"},
           {"name":"group2","all":["secret.invalid","other.invalid"],"type":"URLTest","now":"secret.invalid",
             "history":[{"delay":29,"time":"2024-04-20T10:10:10Z"}]},
           {"name":"synthetic-b","all":["other.invalid","DIRECT"],"type":"Selector","now":"other.invalid"},
           {"name":"even","all":["other.invalid","secret.invalid"],"type":"LoadBalance"}]}
        """));
        return c;
    }
    static LiveView Data(string connections) =>Setup().Project(Samples.Load(),
        Json("{\"downloadTotal\":111,\"uploadTotal\":222,\"connections\":["+connections+"]}"),default);
    [Fact] public void OnlyBusinessCountsAndAliasesEscapeBoundary(){
        var x=Data("""
        {"metadata":{"process":"Codex.exe","processPath":"C:/Users/NeverExport","destinationIP":"203.0.113.42","host":"api.openai.com","inboundUser":"NeverExport"},
        "chains":["other.invalid","group2","synthetic-a"],"rule":"DomainSuffix","rulePayload":"NeverExport"},
        {"metadata":{"host":"not-for-export.invalid","process":"private.exe"},"chains":["other.invalid","unknown-group"],"rule":"unsanitized-value"},
        {"metadata":{"host":"api.openai.com"},"chains":["secret.invalid","synthetic-a"],"rule":"DomainSuffix"}
        """);
        var frame=new LiveSample(DateTimeOffset.Now,"demo",true,null,null,x,new(0,0,1,2,false),"",null);
        foreach(var forbidden in new[]{"synthetic-a","synthetic-b","group2","secret.invalid","other.invalid","203.0.113.42","NeverExport",
            "api.openai.com","private.exe","not-for-export.invalid","unknown-group","unsanitized-value"}){
            Assert.DoesNotContain(forbidden,frame.Summary());
            Assert.DoesNotContain(forbidden,JsonSerializer.Serialize(frame));
        }
        Assert.Equal(3,x.Counts.Total); Assert.Equal(2,x.Counts.Same);Assert.Equal(1,x.Counts.Insufficient);
        var flow=Assert.Single(x.Apps,a=>a.App=="Codex");
        Assert.Equal("程序名推测",flow.Basis);Assert.Contains("节点 02",flow.Path);
        Assert.Contains(x.Apps,a=>a.App=="OpenAI 等共享服务");
        Assert.Contains(x.Groups,g=>g.Name=="专用组"&&g.Selected.EndsWith("节点 01",StringComparison.Ordinal));
        Assert.Contains(x.Groups,g=>g.Type=="负载均衡"&&g.Selected=="按连接分配");
        Assert.Contains(x.Groups,g=>g.Delay==29 && g.Checked.HasValue);
        Assert.Equal(2,x.Nodes.Single(n=>n.Name=="节点 02").Connections);
    }
    [Fact] public void CompareAllFiveClassesPerFrameNoAccumulation(){
        var x=Data("""
        {"metadata":{"host":"chatgpt.com"},"chains":["secret.invalid","synthetic-a"],"rule":"DomainSuffix"},
        {"metadata":{"host":"store.steampowered.com"},"chains":["DIRECT","synthetic-b"],"rule":"DomainSuffix"},
        {"metadata":{"host":"d2z2594camlaoa.cloudfront.net"},"chains":["secret.invalid"],"rule":"Domain"},
        {"metadata":{"host":"api.openai.com"},"chains":["DIRECT"],"rule":"DomainSuffix"},
        {"metadata":{"host":"api.openai.com"},"chains":["DIRECT"],"rule":"DomainSuffix"},
        {"metadata":{},"chains":[]}
        """);
        Assert.Equal(new ComparisonCounts(1,1,1,2,1),x.Counts);
        Assert.Equal(5,x.Apps.Length);
        Assert.Equal(6,x.Counts.Total);
        Assert.Equal(0,Data("").Counts.Total);
        Assert.DoesNotContain(x.Apps,a=>a.App=="Codex");
    }
    [Fact] public void DifferentDuelOriginMustNotBeMarkedAsIntentional(){
        var x=Data("""
        {"metadata":{"host":"d2z2594camlaoa.cloudfront.net"},"chains":["other.invalid"],"rule":"Domain"}
        """);
        Assert.Equal(1,x.Counts.Insufficient);
    }
    [Fact] public void DirectInsideProtectedGroupIsNeverExpected(){
        var x=Data("""
        {"metadata":{"host":"api.openai.com"},"chains":["DIRECT","synthetic-a"],"rule":"DomainSuffix"}
        """);
        Assert.Equal(1,x.Counts.Unexplained);
    }
    [Fact] public void MissingConnectionDoesNotCreateDirectRecord(){
        var x=Data("");
        Assert.Empty(x.Apps);Assert.Equal(0,x.Counts.Total);Assert.All(x.Nodes,n=>Assert.Equal(0,n.Connections));
    }
    [Theory]
    [InlineData("store.steampowered.com","Steam 商店")]
    [InlineData("steamcommunity.com.","Steam 社区")]
    [InlineData("dl.steam.clngaa.com","Steam 下载")]
    [InlineData("chatgpt.com","ChatGPT")]
    [InlineData("api.openai.com","OpenAI 等共享服务")]
    [InlineData("warthunder.com","战争雷霆")]
    [InlineData("www.bilibili.com","哔哩哔哩")]
    [InlineData("yugioh-masterduel.konami.net","游戏王 大师决斗")]
    [InlineData("chatgpt.com.example.invalid","其他连接")]
    public void AppDomainIsNotASpecificProcess(string target,string expected)
    {
        var h=Host.Parse(target);
        var item=Passive.App("",Samples.Load().Match(h).Id,h.Name);
        Assert.Equal(expected,item.Item1);
        Assert.NotEqual("程序名推测",item.Item2);
    }
    [Fact] public void NewSessionDoesNotReuseIdentifierKey(){
        var one=new AliasBook();var two=new AliasBook();
        Assert.NotEqual(one.Key("a"),two.Key("a"));
        Assert.Equal(one.Key("a"),one.Key("a"));
    }
    [Fact] public void GroupCycleAndStaleSelectionHaveBoundedOutput(){
        var c=Catalog.Read(new(),Json("""{"rules":[]}"""));
        c.SetGroups(Json("""{"proxies":[{"name":"a","all":["b"],"now":"b"},{"name":"b","all":["a"],"now":"a"},{"name":"c","all":["d"],"now":"not-a-member"}]}"""));
        var v=c.Project(Samples.Load(),Json("""{"connections":[],"downloadTotal":0,"uploadTotal":0}"""),default);
        Assert.All(v.Nodes,n=>Assert.False(n.Selected));
        Assert.Contains(v.Groups,g=>g.Selected=="未知");
        Assert.All(v.Groups,g=>Assert.True(g.Selected.Length<40));
    }
    [Fact] public void TruncatedOrInvalidSnapshotFailsClosed(){
        var c=Setup();var p=Samples.Load();
        foreach(var frame in new[]{"""{"downloadTotal":2,"uploadTotal":1}""","""{"connections":[],"downloadTotal":-1,"uploadTotal":3}""",
            """{"connections":[],"uploadTotal":1}""","""{"connections":[],"downloadTotal":1.5,"uploadTotal":1}"""}){
            Assert.Throws<InvalidDataException>(()=>c.Project(p,Json(frame),default));
        }
        Assert.Throws<InvalidDataException>(()=>c.SetGroups(Json("""{"proxies":[{"name":"new","all":[]},{"name":"new","all":[]}]}""")));
    }
    [Fact] public void EndpointSetOnlyAndNoCustomUri(){
        var all=Enum.GetValues<ReadApi>().Select(e=>LocalTransport.Endpoint(e,e==ReadApi.PacHeader)).ToArray();
        Assert.Equal(5,all.Length);
        Assert.All(all,u=>{Assert.Equal("127.0.0.1",u.Host);Assert.Empty(u.UserInfo);Assert.Empty(u.Query);Assert.True(u.IsLoopback);});
        Assert.Equal(new[]{"/version","/group","/rules","/connections","/proxy.pac"},all.Select(a=>a.AbsolutePath));
        Assert.Throws<InvalidOperationException>(()=>LocalTransport.Endpoint(ReadApi.PacHeader,false));
        Assert.Throws<InvalidOperationException>(()=>LocalTransport.Endpoint(ReadApi.Connections,true));
        Assert.Throws<InvalidOperationException>(()=>LocalTransport.Endpoint((ReadApi)45,false));
    }
    [Fact] public void RejectSharedListenerWrongProcessAndWrongPeer(){
        const uint local=TcpOwner.Localhost;
        var control=new TcpOwner(2,local,9090,0,0,7);
        Assert.Equal(7,TcpOwner.Listener([control],9090));
        Assert.Equal(-1,TcpOwner.Listener([control,control],9090));
        Assert.Equal(-1,TcpOwner.Listener([control with {Local=0}],9090));
        Assert.Equal(-1,TcpOwner.Listener([control with {Local=1}],9090));
        var peer=new TcpOwner(5,local,9090,local,55001,7);
        Assert.True(TcpOwner.PeerOwned([peer],9090,55001,7));
        Assert.False(TcpOwner.PeerOwned([peer],9090,55001,8));
        Assert.False(TcpOwner.PeerOwned([peer],9090,55000,7));
        Assert.False(TcpOwner.PeerOwned([peer with {Remote=0}],9090,55001,7));
        Assert.False(TcpOwner.PeerOwned([peer,peer],9090,55001,7));
    }
    [Fact] public void MinimizeBackoffAndSuccessReset(){
        int[] fg=[2,4,8,16,60,60],bg=[12,16,24,32,60,60];
        for(int i=0;i<fg.Length;i++){
            Assert.Equal(fg[i],ReadOnlyMonitor.Interval(false,i));
            Assert.Equal(bg[i],ReadOnlyMonitor.Interval(true,i));
        }
        Assert.Equal(2,ReadOnlyMonitor.Interval(false,0));
    }
    [Fact] public async Task CanceledOrDisposedSessionMustNotTouchWindows(){
        var monitor=new ReadOnlyMonitor(Samples.Load());
        await Assert.ThrowsAnyAsync<OperationCanceledException>(()=>monitor.Sample(new CancellationToken(true)));
        monitor.Dispose();
        await Assert.ThrowsAsync<ObjectDisposedException>(()=>monitor.Sample(CancellationToken.None));
    }
    [Fact] public void OnlyFullGameConditionIsEvidence(){
        Assert.False(RuleInventory.IsGameRule("uu-session"));
        Assert.False(RuleInventory.IsGameRule("((RuleSet,uu-session))"));
        Assert.True(RuleInventory.IsGameRule("((OR,((SrcIPCIDR,127.0.0.1/32) || (SrcIPCIDR,::1/128))) && (RuleSet,uu-session))"));
        Assert.Equal(0,Data("""{"metadata":{"host":"warthunder.com","process":"aces.exe"},"rule":"ProcessName","chains":["DIRECT"]}""").GameSignals);
    }
    [Fact] public void DriftedRuleInventoryFailsIndividualTraits(){
        var rows=Enumerable.Repeat(Json("""{"type":"Match","proxy":"general","payload":""}"""),188).ToArray();
        rows[22]=Json("""{"type":"IPCIDR","proxy":"DIRECT","payload":"127.0.0.0/8"}""");
        ExtraCheck[] Read()=>RuleInventory.Check(rows,s=>s=="DIRECT"?"本地直连":"通用组");
        var result=Read();
        Assert.Equal(21,result.Length);Assert.Equal(2,result.Count(r=>r.Verified));
        rows[22]=Json("""{"type":"IPCIDR","proxy":"general","payload":"127.0.0.0/8"}""");
        Assert.Single(Read(),r=>r.Verified);
    }
}
