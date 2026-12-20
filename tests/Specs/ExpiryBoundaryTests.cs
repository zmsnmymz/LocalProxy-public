using DshProxy.Core;
using Xunit;
namespace DshProxy.Specs;

public sealed class ExpiryBoundaryTests : IClock
{
    public long Seconds { get; set; } = 1;
    const string A="192.0.2.40:41001",B="192.0.2.41:41002";
    Observation Frame(string node="A",long gen=8,string target=A) => new(Seconds,UuState.Active,"WT",node,gen,true,true,[target]);
    Lease Issue(string node="A",long gen=8,string target=A)=>new Sessions(this).Observe(Frame(node,gen,target));
    static bool Allowed(LeaseReceiver r,Lease l,string target=A)=>r.WouldMatch(l.Identity,"WT",Entry.Explicit,target);

    [Theory]
    [InlineData("A",8,B)]
    [InlineData("B",8,B)]
    [InlineData("A",9,A)]
    public void AmbiguousSameTickWithdrawsEarlierAddress(string node,long gen,string relay){
        var r=new LeaseReceiver(this);
        var a=Issue();Assert.True(r.Offer(a));Assert.True(Allowed(r,a));
        Assert.False(r.Offer(Issue(node,gen,relay)));
        Assert.False(Allowed(r,a));Assert.False(r.Offer(a));
    }
    [Theory]
    [InlineData(UuState.Stopped)]
    [InlineData(UuState.Exited)]
    [InlineData(UuState.Active)]
    public void SameTickLossEvenWhenProducerRejectsSecondMessage(UuState state){
        var r=new LeaseReceiver(this);var s=new Sessions(this);var a=s.Observe(Frame());
        Assert.True(r.Offer(a));var rejected=s.Observe(Frame("B",8,B) with {State=state});
        Assert.Empty(rejected.Relays);Assert.False(r.Offer(rejected));Assert.False(Allowed(r,a));
        r.Revoke();Seconds++;Assert.False(r.Offer(Issue("B",9,B)));
    }
    [Fact] public void NewReceiverCannotReclaimAnOldOfferOrItsCopy(){
        var r=new LeaseReceiver(this);var a=Issue();Assert.True(r.Offer(a));r.Revoke();
        var restart=new LeaseReceiver(this);
        Assert.False(restart.Offer(a));
        Assert.False(restart.Offer(a with {Identity="9-WT-B-1"}));
        Assert.False(restart.Offer(new Lease(a.State,a.Identity,a.Game,a.Until,a.Relays,a.Overflow)));
    }
    [Fact] public void UnclaimedMessageFromBeforeRestartIsIneligible(){
        var pending=Issue();
        var restarted=new LeaseReceiver(this);
        Assert.False(restarted.Offer(pending));
        Assert.False(Allowed(restarted,pending));
        Seconds++;
        var fresh=Issue("B",9,B);
        Assert.True(restarted.Offer(fresh));
        Assert.True(Allowed(restarted,fresh,B));
    }
    [Fact] public void OldGenerationWithLaterStampCannotReplaceTheActiveGame(){
        var r=new LeaseReceiver(this);var a=Issue("B",9,B);Assert.True(r.Offer(a));
        Seconds++;Assert.False(r.Offer(Issue()));Assert.True(Allowed(r,a,B));
        var s=new Sessions(this);s.Observe(Frame("B",9,B));Seconds++;Assert.Empty(s.Observe(Frame()).Relays);
    }
    [Fact] public void SameInstantRevokeAndOfferAreSerialized(){
        var r=new LeaseReceiver(this);var a=Issue();
        Parallel.Invoke(()=>r.Offer(a),r.Revoke);
        Assert.False(Allowed(r,a));Assert.False(r.Offer(a));
    }
    [Theory]
    [InlineData(6)]
    [InlineData(3601)]
    public void SuspendOrBoundaryThenRollbackNeverRearms(long t){
        var r=new LeaseReceiver(this);var s=new Sessions(this);var a=s.Observe(Frame());Assert.True(r.Offer(a));
        Seconds=5;Assert.True(Allowed(r,a));
        Seconds=t;Assert.Empty(s.Current.Relays);Assert.False(Allowed(r,a));
        Seconds=2;Assert.Empty(s.Current.Relays);Assert.False(Allowed(r,a));Assert.False(r.Offer(Issue()));
    }
    [Fact] public void BackwardsTimeInsideWindowAndOverflowFailClosed(){
        var s=new Sessions(this);s.Observe(Frame());Seconds=4;Assert.Single(s.Current.Relays);
        Seconds=2;Assert.Empty(s.Current.Relays);
        Seconds=long.MaxValue;Assert.Empty(new Sessions(this).Observe(Frame()).Relays);
    }
}
