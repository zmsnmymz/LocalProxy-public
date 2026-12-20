using DshProxy.Core;
using DshProxy.Runtime;
using Xunit;

namespace DshProxy.Specs;

public sealed class SessionTests : IClock
{
    public long Seconds {get; private set;}
    Observation Frame(long t,string game="WT",string node="a",long gen=1)
    {
        Seconds=t;
        return new(t,UuState.Active,game,node,gen,true,true,["203.0.113.1:4500"]);
    }
    [Fact]
    public void M02_NoReplayOrRenewalAfterCrash()
    {
        var s=new Sessions(this);
        var lease=s.Observe(Frame(1));
        Assert.True(lease.IsLive(5));
        Seconds=6;
        Assert.Equal(UuState.Uncertain,s.Current.State);
        Assert.False(lease.IsLive(Seconds));
        Assert.Equal(UuState.Off,new Sessions(this).Current.State);
        Assert.All(Bundle.Build(Samples.Load(),Mode.Compatible).Files().Values,text=>
            Assert.DoesNotContain("203.0.113.1",text));
    }
    [Fact]
    public void M05_EvidenceSwitchGameAndUnexpectedExit()
    {
        var s=new Sessions(this);
        Assert.Empty(s.Observe(Frame(0) with{Verified=false}).Relays);
        Assert.Empty(s.Observe(Frame(1) with{Correlated=false}).Relays);
        Assert.Empty(s.Observe(Frame(2) with{Relays=[]}).Relays);
        Assert.Empty(s.Observe(Frame(3) with{Relays=["203.0.113.1:443","openai.com:4500"]}).Relays);
        var old=s.Observe(Frame(4));
        Assert.Empty(s.Observe(Frame(5) with{State=UuState.Switching}).Relays);
        var next=s.Observe(Frame(6,node:"b") with{Relays=["203.0.113.2:4500"]});
        Assert.NotEqual(old.Identity,next.Identity);
        Assert.DoesNotContain(old.Relays.Single(),next.Relays);
        var md=s.Observe(Frame(7,"MD","b"));
        Assert.NotEqual(next.Identity,md.Identity);
        Assert.Equal("MD",md.Game);
        Assert.NotEqual(md.Identity,s.Observe(Frame(8,"MD","b",2)).Identity);
        Assert.Empty(s.Observe(Frame(9) with{State=UuState.Exited}).Relays);
        Assert.Empty(s.Observe(Frame(10) with{State=UuState.Recovering}).Relays);
    }
    [Fact]
    public void M06_ScopeAndOverflow()
    {
        var s=new Sessions(this);
        var x=s.Observe(Frame(0) with { Relays=Enumerable.Range(4500,300).Select(n=>$"203.0.113.1:{n}").ToArray() });
        Assert.Equal(44,x.Overflow);
        const string relay="203.0.113.1:4500";
        Assert.True(x.WouldYield(1,x.Identity,"WT",Entry.Explicit,relay));
        Assert.False(x.WouldYield(1,"other","WT",Entry.Explicit,relay));
        Assert.False(x.WouldYield(1,x.Identity,"aces.exe",Entry.Explicit,relay));
        Assert.False(x.WouldYield(1,x.Identity,"WT",Entry.Phone,relay));
        Assert.False(x.WouldYield(1,x.Identity,"WT",Entry.Explicit,"203.0.113.1:6000"));
        Assert.False(x.WouldYield(1,x.Identity,"WT",Entry.Explicit,"api.openai.com:4500"));
        Assert.False(x.WouldYield(5,x.Identity,"WT",Entry.Explicit,relay));
    }
}
