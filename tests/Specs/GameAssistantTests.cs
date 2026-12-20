using DshProxy.Core;
using DshProxy.Runtime;
using Xunit;
namespace DshProxy.Specs;

public sealed class GameAssistantTests
{
    static readonly Policy policy=Samples.Load();
    static readonly DateTimeOffset Stamp=new(2026,1,1,14,32,8,TimeSpan.Zero);
    static LiveSample View(bool? detected,string code="",int age=0){
        Flow[] flows=code==""?[]:[new Flow("战争雷霆","程序名推测","本地直连","游戏会话规则","未知",Difference.Insufficient,1){Code=code,VerifiedGameBypass=true}];
        return new(Stamp,"模拟",false,null,new(Stamp.AddSeconds(-age),"","","",[]){UuDetected=detected},
            new(flows,[],[],[],0,0,0,0,flows.Length),null,"",null);
    }
    [Fact] public void ProcessIsNotHandoffAndMissingSnapshotDoesNotEraseLocalTime(){
        var info=GameCard.FromSample(View(true,age:25) with {Snapshot=null});
        Assert.Equal("UU 已打开，无法确认战雷是否加速",info.Summary);
        Assert.Equal("14:31:43",info.Facts[0].Stamp);
        Assert.Equal(4,info.Facts.Length);
        Assert.Single(info.Facts,f=>f.Supported);
        Assert.All(info.Facts,x=>Assert.NotEmpty(x.Detail));
        Assert.All(GameCard.FromSample(null).Facts,x=>Assert.False(x.Supported));
        Assert.False(GameCard.FromSample(View(true,age:66)).Facts[0].Supported);
    }
    [Theory]
    [InlineData("AI",false)]
    [InlineData("MD",false)]
    [InlineData("?",false)]
    [InlineData("WT",true)]
    [InlineData("WT-AUTH",true)]
    public void SharedIpAndProcessClueCannotAttributeOtherTargetsToWarThunder(string code,bool hit){
        var facts=GameCard.FromSample(View(false,code)).Facts;
        Assert.Equal(hit,facts[2].Supported);
        Assert.False(facts[1].Supported);Assert.False(facts[3].Supported);
    }
    [Theory]
    [InlineData(999)]
    [InlineData(16001)]
    public void StaleOrBackwardsDisplayTimeCannotReuseABypassHit(long now){
        var sample=View(true,"WT") with {StampMs=1000};
        Assert.True(GameCard.FromSample(sample,1001).Facts[2].Supported);
        var card=GameCard.FromSample(sample,now);
        Assert.All(card.Facts,f=>Assert.False(f.Supported));
        Assert.Contains("过期",card.Hint);
        Assert.Equal("无记录",card.Facts[3].Stamp);
    }
    [Fact] public void UdpClueAndAuxiliaryExitDoNotProveHandoff(){
        var p=new GamePlayback();p.Apply(GameAction.Start);
        var frame=p.State;
        Assert.True(p.Describe().Facts[1].Supported);
        Assert.False(p.Describe().Facts[2].Supported);Assert.False(p.Describe().Facts[3].Supported);
        var exited=UuConfidence.Assess(true,true,frame with{Correlated=false},1,1,"WT","A",true,true);
        Assert.True(exited.Detected && exited.LocalBypass);
        Assert.False(exited.Possible || exited.Confirmed);
        p.Apply(GameAction.Crash);Assert.Empty(p.Current.Relays);
        Assert.All(p.Describe().Facts,x=>Assert.False(x.Supported));
        Assert.Equal("未知",p.Describe().Facts[0].Value);
    }
    [Fact] public void GameAndNodeSwitchRetirePreviousInstanceButLeaveStaticTargets(){
        var playback=new GamePlayback();playback.Apply(GameAction.Start);
        var a=playback.Current;
        var flow=new GameFlow(a.Identity,1,"WT",true,Entry.Explicit,"192.0.2.40:41001");
        Assert.True(GameScope.Propose(a,1,flow));
        foreach(var other in new[]{flow with {Generation=2},flow with {VerifiedInstance=false},flow with{Identity="aces.exe"},
            flow with {Endpoint="192.0.2.40:41002"},flow with {Entry=Entry.Phone},flow with {Game="MD"}})
            Assert.False(GameScope.Propose(a,1,other));
        playback.Apply(GameAction.SwitchNode);
        var b=playback.Current;
        Assert.False(GameScope.Propose(a,2,flow));Assert.DoesNotContain(a.Relays.Single(),b.Relays);
        playback.Apply(GameAction.SwitchGame);var md=playback.Current;
        Assert.False(b.IsLive(3));Assert.Equal("MD",md.Game);Assert.DoesNotContain(b.Relays.Single(),md.Relays);
        playback.Apply(GameAction.Cancel);Assert.False(md.IsLive(4));Assert.Empty(playback.Current.Relays);
        foreach(var name in new[]{"warthunder.com","yugioh-masterduel.konami.net"})
            Assert.Equal(Route.Direct,Independent.Decide(policy,new(Host.Parse(name))).Exit);
    }
    [Theory]
    [InlineData("chatgpt.com","AI",Pac.P,Pac.P,Route.Dedicated)]
    [InlineData("api.openai.com","AI",Pac.P,Pac.P,Route.Dedicated)]
    [InlineData("auth0.com","AI",Pac.P,Pac.P,Route.Dedicated)]
    [InlineData("steamcommunity.com","COMMUNITY",Pac.F,Pac.P,Route.General)]
    [InlineData("login.steampowered.com","LOGIN",Pac.F,Pac.P,Route.General)]
    [InlineData("store.steampowered.com","STORE",Pac.F,Pac.P,Route.General)]
    [InlineData("cm.steamserver.net","CM",Pac.D,Pac.D,Route.General)]
    [InlineData("steamcontent.com","DL",Pac.F,Pac.P,Route.General)]
    [InlineData("dl.steam.clngaa.com","DL-EDGE",Pac.D,Pac.D,Route.General)]
    [InlineData("cdn.battleye.com","BE-CDN",Pac.F,Pac.F,Route.General)]
    [InlineData("battleye.com","BE",Pac.D,Pac.D,Route.Direct)]
    [InlineData("api.bilibili.com","BILI-API",Pac.D,Pac.D,Route.Direct)]
    [InlineData("other.invalid","DEFAULT",Pac.F,Pac.F,Route.General)]
    public void NameOnSameSocketAlwaysKeepsStaticPolicy(string domain,string id,Pac compatible,Pac strict,Route route){
        var p=new GamePlayback();p.Apply(GameAction.Start);var lease=p.Current;
        var flow=new GameFlow(lease.Identity,1,"WT",true,Entry.Explicit,"192.0.2.40:41001",domain);
        Assert.False(GameScope.Propose(lease,1,flow));
        foreach(var mode in Enum.GetValues<Mode>()){
            var router=new Router(policy);
            var explicitResult=router.Explain(domain,Entry.Explicit,mode);
            Assert.Equal((id,route),(explicitResult.Id,explicitResult.Core));
            var body=Compiler.Script(policy,Entry.Desktop,mode);
            Assert.Equal(mode==Mode.Compatible?compatible:strict,new JsPac(body,Entry.Desktop).Evaluate(domain));
        }
    }
    [Fact] public void EarlierUnresolvedRulePreventsSiteRegionOrDefaultGuess(){
        foreach(var h in new[]{"keep.sites.invalid","a.sites.invalid","ordinary.invalid","f.fetch.invalid"})
        foreach(var address in new[]{AddressProof.RegionalHit,AddressProof.RegionalMiss}){
            var i=new IndependentInput(Host.Parse(h),AppIdentity.OrdinaryVerified,SiteFixture.Pinned,address,true);
            Assert.Equal(Route.Unknown,Independent.Decide(policy,i).Exit);
            Assert.Equal(Route.Dedicated,Independent.Decide(policy,i with {Host=Host.Parse("chatgpt.com")}).Exit);
        }
    }
}
