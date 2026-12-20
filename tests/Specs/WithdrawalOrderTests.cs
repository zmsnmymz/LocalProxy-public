using DshProxy.Core;
using Xunit;

namespace DshProxy.Specs;
public sealed class WithdrawalOrderTests
{
    sealed class Clock : IClock { public long Seconds { get; set; } }
    const string Relay = "192.0.2.45:4500";

    static Lease Produce(IClock clock, long at, string node = "a", long gen = 1)
    {
        var sessions = new Sessions(clock);
        return sessions.Observe(new Observation(at, UuState.Active, "WT", node, gen, true, true, [Relay]));
    }

    static Lease Withdraw(IClock clock, long at, UuState state)
    {
        var sessions = new Sessions(clock);
        return sessions.Observe(new Observation(at, state));
    }

    static bool Matches(LeaseReceiver receiver, Lease lease) =>
        receiver.WouldMatch(lease.Identity, "WT", Entry.Explicit, Relay);

    [Theory]
    [InlineData(UuState.Stopped, 1L)]
    [InlineData(UuState.Exited, 1L)]
    [InlineData(UuState.Stopped, 2L)]
    [InlineData(UuState.Exited, 2L)]
    public void WithdrawalRejectsDelayedLeaseDeliveredInSameSecond(UuState state, long issued)
    {
        var clock = new Clock { Seconds = issued };
        var receiver = new LeaseReceiver(clock);
        var delayed = Produce(clock, issued, "a", 1);
        clock.Seconds = 2;
        Assert.False(receiver.Offer(Withdraw(clock, 2, state)));
        Assert.False(receiver.Offer(delayed));
        Assert.False(Matches(receiver, delayed));
    }

    [Theory]
    [InlineData(UuState.Stopped)]
    [InlineData(UuState.Exited)]
    public void WithdrawalRejectsSameSecondNewLeaseAndInvalidatesPreviousAddress(UuState state)
    {
        var clock = new Clock { Seconds = 1 };
        var receiver = new LeaseReceiver(clock);
        var previous = Produce(clock, 1, "a", 1);
        Assert.True(receiver.Offer(previous));
        Assert.True(Matches(receiver, previous));
        clock.Seconds = 2;
        Assert.False(receiver.Offer(Withdraw(clock, 2, state)));
        Assert.False(Matches(receiver, previous));
        var fresh = Produce(clock, 2, "b", 2);
        Assert.False(receiver.Offer(fresh));
        Assert.False(Matches(receiver, fresh));
    }

    [Theory]
    [InlineData(UuState.Stopped)]
    [InlineData(UuState.Exited)]
    public void NonPermanentWithdrawalAllowsNextSecondHigherGenerationButPermanentRevokeDoesNot(UuState state)
    {
        var clock = new Clock { Seconds = 1 };
        var receiver = new LeaseReceiver(clock);
        var first = Produce(clock, 1, "a", 1);
        Assert.True(receiver.Offer(first));
        clock.Seconds = 2;
        Assert.False(receiver.Offer(Withdraw(clock, 2, state)));
        clock.Seconds = 3;
        var resumed = Produce(clock, 3, "b", 2);
        Assert.True(receiver.Offer(resumed));
        Assert.True(Matches(receiver, resumed));
        Assert.False(Matches(receiver, first));
        receiver.Revoke();
        clock.Seconds = 4;
        var afterRevoke = Produce(clock, 4, "c", 3);
        Assert.False(receiver.Offer(afterRevoke));
        Assert.False(Matches(receiver, afterRevoke));
        Assert.False(Matches(receiver, resumed));
    }
}
