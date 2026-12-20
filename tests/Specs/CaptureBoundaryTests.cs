using DshProxy.Core;
using System.Text.Json;
using Xunit;

namespace DshProxy.Specs;

public sealed class CaptureBoundaryTests
{
    sealed class Clock : IClock { public long Seconds {get;set;}=12; }
    const string Ep="192.0.2.42:41001";
    static Observation Frame(Clock c,long gen)=>new(c.Seconds,UuState.Active,"WT","A",gen,true,true,[Ep]);
    static bool Matches(LeaseReceiver r,Lease l)=>r.WouldMatch(l.Identity,"WT",Entry.Explicit,Ep);

    [Theory]
    [InlineData(true,1,2,3,2,false)]
    [InlineData(false,2,1,3,2,false)]
    [InlineData(true,2,1,3,3,true)]
    [InlineData(false,1,2,3,4,true)]
    [InlineData(true,4,1,2,3,false)]
    [InlineData(false,3,2,1,3,true)]
    public void LaterValidCapturesInBlockedSecondOnlyRaiseFloor(
        bool shared,int a,int b,int c,int next,bool allow)
    {
        var clock=new Clock();
        var r=new LeaseReceiver(clock);
        var signer=new Sessions(clock);
        Lease Issue(int n)=>(shared?signer:new Sessions(clock)).Observe(Frame(clock,n));
        var first=Issue(a);
        Assert.True(r.Offer(first));
        foreach(var generation in new[]{b,c,c,1}){
            var conflict=Issue(generation);
            Assert.False(r.Offer(conflict));
            Assert.False(Matches(r,first));
            Assert.False(Matches(r,conflict));
        }
        clock.Seconds++;
        // A new signer must not be relying on local signer state to reject the old generation.
        var recovery=new Sessions(clock).Observe(Frame(clock,next));
        Assert.Equal(allow,r.Offer(recovery));
        Assert.Equal(allow,Matches(r,recovery));
    }

    [Theory]
    [InlineData("cached-raw")]
    [InlineData("cached-lease")]
    [InlineData("pre-cut-copy")]
    [InlineData("anonymous")]
    [InlineData("unsigned")]
    [InlineData("unverified")]
    [InlineData("uncorrelated")]
    [InlineData("no-relays")]
    [InlineData("rewritten")]
    [InlineData("spent")]
    [InlineData("json")]
    public void ThirdArrivalWithoutNewVerifiedEvidenceCannotRaiseFloor(string kind)
    {
        var clock=new Clock();
        var r=new LeaseReceiver(clock);
        Lease Issue(Observation o)=>new Sessions(clock).Observe(o);
        Assert.True(r.Offer(Issue(Frame(clock,1))));
        var cached=Frame(clock,999);
        var pending=Issue(cached);
        Assert.False(r.Offer(Issue(Frame(clock,2))));
        var high=Frame(clock,999);
        Lease Consumed(){
            var other=new Clock();
            var second=new LeaseReceiver(other);
            var claimed=new Sessions(other).Observe(high);
            Assert.True(second.Offer(claimed));
            return claimed;
        }
        Lease third=kind switch{
            "cached-raw"=>Issue(cached),
            "cached-lease"=>pending,
            "pre-cut-copy"=>Issue(cached with{Relays=cached.Relays!.ToArray()}),
            "anonymous"=>new(UuState.Stopped,"999-WT-A-12","WT",17,new HashSet<Host>(),0),
            "unsigned"=>Sessions.Project(high,clock.Seconds),
            "unverified"=>Issue(high with {Verified=false}),
            "uncorrelated"=>Issue(high with {Correlated=false}),
            "no-relays"=>Issue(high with {Relays=[]}),
            "rewritten"=>Issue(high) with {Identity="999-WT-A-12"},
            "spent"=>Consumed(),
            _=>Issue(JsonSerializer.Deserialize<Observation>(JsonSerializer.Serialize(high))!)
        };
        Assert.False(r.Offer(third));
        Assert.False(Matches(r,third));
        clock.Seconds++;
        var valid=Issue(Frame(clock,2));
        Assert.True(r.Offer(valid));
        Assert.True(Matches(r,valid));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void WithdrawalCoversUnclaimedCapturesAndRestartPreservesHighestGeneration(bool explicitRevoke)
    {
        var clock=new Clock();
        var r=new LeaseReceiver(clock);
        var s=new Sessions(clock);
        var first=s.Observe(Frame(clock,4));
        Assert.True(r.Offer(first));
        var pending=Frame(clock,99);
        if(explicitRevoke)r.Revoke();
        else Assert.False(r.Offer(s.Observe(new(clock.Seconds,UuState.Stopped))));
        var next=new LeaseReceiver(clock);
        Assert.False(Matches(r,first));
        Assert.False(next.Offer(new Sessions(clock).Observe(pending with {Relays=pending.Relays!.ToArray()})));
        clock.Seconds++;
        Assert.False(next.Offer(new Sessions(clock).Observe(Frame(clock,3))));
        clock.Seconds++;
        var good=new Sessions(clock).Observe(Frame(clock,4));
        Assert.True(next.Offer(good));
        Assert.True(Matches(next,good));
        Assert.False(Matches(r,good));
        clock.Seconds+=5;
        Assert.False(Matches(next,good));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void PendingCaptureCannotChangeGenerationOrRelayWhileWaiting(bool changeGeneration)
    {
        var clock=new Clock();
        var r=new LeaseReceiver(clock);
        var raw=Frame(clock,2);
        var original=new Sessions(clock).Observe(raw);
        var changed=changeGeneration?raw with{Gen=999}:raw with{Relays=["192.0.2.43:43001"]};
        Assert.Empty(new Sessions(clock).Observe(changed).Relays);
        Assert.True(r.Offer(original));
        Assert.True(Matches(r,original));
        clock.Seconds++;
        Assert.True(r.Offer(new Sessions(clock).Observe(Frame(clock,2))));
    }

    [Fact]
    public void UnconsumedCaptureCannotBeResignedUnderAFreshClockAfterCancellation()
    {
        var clock=new Clock();
        var raw=Frame(clock,4);
        var a=new Sessions(clock);
        Assert.Single(a.Observe(raw).Relays);
        clock.Seconds++;
        a.Observe(new(clock.Seconds,UuState.Stopped));
        var rebuilt=new Clock {Seconds=clock.Seconds};
        var r=new LeaseReceiver(rebuilt);
        var s=new Sessions(rebuilt);
        Assert.False(r.Offer(s.Observe(raw with {Relays=raw.Relays!.ToArray()})));
        rebuilt.Seconds++;
        Assert.True(r.Offer(s.Observe(Frame(rebuilt,4))));
    }

    [Fact]
    public void ClockRollbackBlocksEvenReconstructedPair()
    {
        var clock=new Clock();
        var r=new LeaseReceiver(clock);
        var first=new Sessions(clock).Observe(Frame(clock,1));
        Assert.True(r.Offer(first));
        clock.Seconds--;
        Assert.False(Matches(r,first));
        clock.Seconds+=2;
        Assert.False(new LeaseReceiver(clock).Offer(new Sessions(clock).Observe(Frame(clock,2))));
    }
}
