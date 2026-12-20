using DshProxy.Runtime;
using DshProxy.Core;
using Xunit;

namespace DshProxy.Specs;

public sealed class DeliveryTests
{
    readonly string dir=Path.Combine(AppContext.BaseDirectory,"lab-"+Guid.NewGuid().ToString("N"));
    readonly Policy p=Samples.Load();
    [Theory]
    [InlineData(Fault.Write)]
    [InlineData(Fault.Reject)]
    [InlineData(Fault.Timeout)]
    [InlineData(Fault.ReceiptLost)]
    [InlineData(Fault.Pac)]
    [InlineData(Fault.Notify)]
    [InlineData(Fault.Drift)]
    public void M03_CompensationDoesNotPromoteBrokenVersion(Fault fault)
    {
        var writer=new Delivery(dir);
        var ok=writer.Publish(p,Mode.Compatible,0);
        var failed=writer.Publish(p,Mode.Strict,ok.Sequence,fault);
        Assert.Equal(Phase.Compensated,failed.Phase);
        Assert.Equal(ok.Good,failed.Good);
        Assert.NotEqual(failed.Plan,failed.Core);
        Assert.True(failed.Aligned);
        Assert.Equal("未知",failed.Client);
        Assert.Equal(failed,new Delivery(dir).Inspect());
    }

    [Fact]
    public void M02_M03_RebuildAfterPowerLossAndRollback()
    {
        var d=new Delivery(dir);
        var a=d.Publish(p,Mode.Compatible,0);
        var half=d.Publish(p,Mode.Strict,a.Sequence,Fault.PowerLoss);
        Assert.NotEqual(half.Pac,half.Core);
        Assert.False(half.Aligned);
        var fresh=new Delivery(dir);
        Assert.Throws<InvalidOperationException>(()=>fresh.Publish(p,Mode.Strict,half.Sequence));
        var restored=fresh.Recover();
        Assert.Equal(a.Good,restored.Good);
        var b=fresh.Publish(p,Mode.Strict,restored.Sequence);
        Assert.Equal(Phase.Verified,b.Phase);
        Assert.NotEqual(a.Good,b.Good);
        var r=fresh.Recover(true);
        Assert.True(r.Aligned);
        Assert.Equal(a.Good,r.Pac);
        Assert.Equal(b.Good,r.Previous);
        Assert.DoesNotContain("203.0.113.1",File.ReadAllText(Path.Combine(dir,"versions",r.Good,"desktop.pac")));
    }
    [Fact]
    public void M09_ProtectExternalEditBetweenCheckAndCommit()
    {
        var d=new Delivery(dir);
        var a=d.Publish(p,Mode.Compatible,0);
        Assert.Throws<IOException>(()=>d.Publish(p,Mode.Strict,0));
        string? edit=null;
        var result=d.Publish(p,Mode.Strict,a.Sequence,beforeCommit:()=>{
            var path=Directory.GetDirectories(Path.Combine(dir,"versions")).Single(x=>Path.GetFileName(x)!=a.Good);
            edit=Path.Combine(path,"desktop.pac");
            File.WriteAllText(edit,"externally edited");
            Assert.Throws<IOException>(()=>new Delivery(dir).Publish(p,Mode.Compatible,a.Sequence));
        });
        Assert.Equal(Phase.Compensated,result.Phase);
        Assert.Equal("externally edited",File.ReadAllText(edit!));
        Assert.Equal(a.Good,result.Good);
    }
    [Theory]
    [InlineData("phone.pac")]
    [InlineData("desktop.pac")]
    [InlineData("lab.yaml")]
    public void M04_M10_BadCacheOrMissingRuleUsesIntactPrevious(string artifact)
    {
        var d=new Delivery(dir);
        var a=d.Publish(p,Mode.Compatible,0);
        var b=d.Publish(p,Mode.Strict,a.Sequence);
        var path=Path.Combine(dir,"versions",b.Good,artifact);
        if(artifact=="lab.yaml") File.Delete(path);
        else File.WriteAllText(path,"function FindProxyForURL(url,host){var x=;return 'DIRECT';}");
        var r=new Delivery(dir).Recover();
        Assert.Equal(a.Good,r.Good);
        Assert.True(r.Aligned);
        Assert.Equal(Pac.P,new JsPac(File.ReadAllText(Path.Combine(dir,"versions",r.Good,"phone.pac")),Entry.Phone)
            .Evaluate("api.openai.com"));
    }
    [Fact]
    public void L04_ThirtyChangingSessionsNoPublicationOrWrites()
    {
        var d=new Delivery(dir);
        var a=d.Publish(p,Mode.Compatible,0);
        var files=Directory.GetFiles(dir,"*",SearchOption.AllDirectories);
        var stamps=files.Select(File.GetLastWriteTimeUtc).ToArray();
        var clock=new Clock();
        var s=new Sessions(clock);
        for(int i=0;i<30;i++)
        {
            clock.Now=i;
            var x=s.Observe(new(i,UuState.Active,"WT","a",1,true,true,[$"203.0.113.{1+i%2}:4500"]));
            Assert.Single(x.Relays);
            Assert.Equal(a,d.Publish(p,Mode.Compatible,a.Sequence));
        }
        Assert.Equal(files.Length,Directory.GetFiles(dir,"*",SearchOption.AllDirectories).Length);
        Assert.Equal(stamps,files.Select(File.GetLastWriteTimeUtc));
        Assert.Equal("203.0.113.2",s.Current.Relays.Single().Name);
    }
    sealed class Clock:IClock { public long Now; public long Seconds=>Now; }

    [Fact]
    public void M11_ComponentFailureAndBoundedBackoff()
    {
        Assert.Equal(Issue.Process,new Probe(Process:false).Check());
        Assert.Equal(Issue.Heartbeat,new Probe(Heartbeat:false).Check());
        Assert.Equal(Issue.Business,new Probe(Business:false).Check());
        Assert.Equal(Issue.Rules,new Probe(Rules:false).Check());
        var s=new Lifecycle().Check(0,new Probe(Mixed:false,Control:true));
        Assert.Equal(Issue.Listener,s.Issue);
        Assert.Equal(500,s.NextMs);
        Assert.Equal(s,s.Check(50,new Probe(Mixed:false)));
        for(int i=1;i<20;i++) s=s.Check(i*5000,new Probe(Handshake:false));
        Assert.Equal(4,s.Attempts);
        Assert.Equal(RunState.Degraded,s.State);
        Assert.Null(s.NextMs);
        var wrong=s.NetworkChanged().Check(0,new Probe(Owned:false));
        Assert.Equal(Issue.Owner,wrong.Issue);
        Assert.Equal(0,wrong.Attempts);
        var sleep=wrong.NetworkChanged().Check(1,new Probe(Network:false));
        Assert.Equal(Issue.Network,sleep.Issue);
        Assert.Equal(RunState.Ready,sleep.NetworkChanged().Check(2,new Probe()).State);
    }
    [Fact]
    public void M12_L02_DuplicatePauseInterruptedAndWake()
    {
        var managed=new Identity("lab.exe","--private",1,Guid.NewGuid());
        using(var a=new Coordinator(dir))
        {
            Assert.Throws<IOException>(()=>new Coordinator(dir));
            a.Pause(managed,managed with{Birth=2},true);
            Assert.Equal(Issue.PauseFailed,a.Status.Issue);
            a.Pause(managed,managed,false);
            Assert.Equal(RunState.Pausing,a.Status.State);
        }
        using var next=new Coordinator(dir);
        next.Check(10,new Probe());
        next.Resume(false);
        Assert.Equal(RunState.Pausing,next.Status.NetworkChanged().State);
        next.Pause(managed,managed,true);
        next.Check(12,new Probe());
        Assert.Equal(RunState.Paused,next.Status.State);
        next.Resume(true);
        next.Check(15,new Probe());
        Assert.Equal(RunState.Ready,next.Status.State);
    }
}
