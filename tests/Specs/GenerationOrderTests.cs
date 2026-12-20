using DshProxy.Core;
using Xunit;

namespace DshProxy.Specs;

public sealed class GenerationOrderTests
{
    sealed class FakeClock : IClock
    {
        public long Seconds { get; set; } = 1;
    }

    const string RelayA = "192.0.2.50:41001";
    const string RelayB = "192.0.2.51:41002";
    const string GameA = "WT";
    const string GameB = "MD";

    static bool Matches(LeaseReceiver receiver, Lease lease, string game, string relay) =>
        receiver.WouldMatch(lease.Identity, game, Entry.Explicit, relay);

    [Theory]
    // variation: 0 = change node, 1 = change game, 2 = change generation only
    [InlineData(true, 3L, 2L, 0)]
    [InlineData(true, 2L, 3L, 0)]
    [InlineData(false, 3L, 2L, 0)]
    [InlineData(false, 2L, 3L, 0)]
    [InlineData(true, 3L, 2L, 1)]
    [InlineData(true, 2L, 3L, 1)]
    [InlineData(false, 3L, 2L, 1)]
    [InlineData(false, 2L, 3L, 1)]
    [InlineData(true, 3L, 2L, 2)]
    [InlineData(true, 2L, 3L, 2)]
    [InlineData(false, 3L, 2L, 2)]
    [InlineData(false, 2L, 3L, 2)]
    public void SameSecondVerifiedActivePairWithdrawsEverything(
        bool sharedIssuer, long firstGen, long secondGen, int variation)
    {
        var clock = new FakeClock { Seconds = 1 };
        var receiver = new LeaseReceiver(clock);
        var shared = sharedIssuer ? new Sessions(clock) : null;

        string node2 = variation == 0 ? "B" : "A";
        string game2 = variation == 1 ? GameB : GameA;
        string relay2 = RelayA;

        Lease Produce(string node, string game, long gen, string relay) =>
            (shared ?? new Sessions(clock)).Observe(
                new Observation(clock.Seconds, UuState.Active, game, node, gen, true, true, [relay]));

        var first = Produce("A", GameA, firstGen, RelayA);
        Assert.True(receiver.Offer(first));
        Assert.True(Matches(receiver, first, GameA, RelayA));

        var second = Produce(node2, game2, secondGen, relay2);
        Assert.False(receiver.Offer(second));
        Assert.False(Matches(receiver, first, GameA, RelayA));
        Assert.False(Matches(receiver, second, game2, relay2));
        Assert.False(receiver.Offer(first));
        Assert.False(Matches(receiver, first, GameA, RelayA));

        clock.Seconds = 2;
        var staleLow = Produce("A", GameA, Math.Min(firstGen, secondGen), RelayA);
        Assert.False(receiver.Offer(staleLow));
        Assert.False(Matches(receiver, staleLow, GameA, RelayA));

        bool firstIsHigh = firstGen > secondGen;
        string highNode = firstIsHigh ? "A" : node2;
        string highGame = firstIsHigh ? GameA : game2;
        string highRelay = firstIsHigh ? RelayA : relay2;
        clock.Seconds = 3;
        var recovered = Produce(highNode, highGame, 3, highRelay);
        Assert.True(receiver.Offer(recovered));
        Assert.True(Matches(receiver, recovered, highGame, highRelay));
        Assert.False(Matches(receiver, first, GameA, RelayA));
        Assert.False(Matches(receiver, staleLow, GameA, RelayA));
    }

    [Theory]
    [InlineData(false, true, GameA, "A", RelayA)]
    [InlineData(true, false, GameA, "A", RelayA)]
    [InlineData(true, true, GameA, "A", "none")]
    [InlineData(true, true, GameA, "A", "192.0.2.50:80")]
    [InlineData(true, true, "BadGame", "A", RelayA)]
    [InlineData(true, true, GameA, "bad-node", RelayA)]
    public void InvalidHighGenerationCannotRaiseProducerOrReceiverFloor(
        bool verified, bool correlated, string game, string node, string relay)
    {
        var clock = new FakeClock { Seconds = 1 };
        var receiver = new LeaseReceiver(clock);
        var sessions = new Sessions(clock);

        var baseline = sessions.Observe(
            new Observation(1, UuState.Active, GameA, "A", 1, true, true, [RelayA]));
        Assert.True(receiver.Offer(baseline));
        Assert.True(Matches(receiver, baseline, GameA, RelayA));

        clock.Seconds = 2;
        string[] relays = relay == "none" ? Array.Empty<string>() : [relay];
        var invalid = new Observation(2, UuState.Active, game, node, 10, verified, correlated, relays);
        var rejected = sessions.Observe(invalid);
        Assert.False(receiver.Offer(rejected));
        Assert.False(Matches(receiver, rejected, game, relay == "none" ? RelayA : relay));

        clock.Seconds = 3;
        var valid = sessions.Observe(
            new Observation(3, UuState.Active, GameA, "B", 5, true, true, [RelayB]));
        Assert.True(receiver.Offer(valid));
        Assert.True(Matches(receiver, valid, GameA, RelayB));
    }

    [Fact]
    public void RewrittenHighGenerationLeaseFromIndependentIssuerCannotRaiseReceiverFloor()
    {
        var clock = new FakeClock { Seconds = 1 };
        var receiver = new LeaseReceiver(clock);

        var baseline = new Sessions(clock).Observe(
            new Observation(1, UuState.Active, GameA, "A", 1, true, true, [RelayA]));
        Assert.True(receiver.Offer(baseline));
        Assert.True(Matches(receiver, baseline, GameA, RelayA));

        clock.Seconds = 2;
        var high = new Sessions(clock).Observe(
            new Observation(2, UuState.Active, GameA, "B", 10, true, true, [RelayB]));
        var rewritten = high with { Identity = high.Identity + "-rewritten" };
        Assert.False(receiver.Offer(rewritten));
        Assert.False(Matches(receiver, rewritten, GameA, RelayB));

        clock.Seconds = 3;
        var lower = new Sessions(clock).Observe(
            new Observation(3, UuState.Active, GameA, "C", 5, true, true, [RelayA]));
        Assert.True(receiver.Offer(lower));
        Assert.True(Matches(receiver, lower, GameA, RelayA));
        Assert.False(Matches(receiver, baseline, GameA, RelayA));
    }

    [Theory]
    [InlineData("B", GameA, RelayB)]
    [InlineData("A", GameB, RelayA)]
    public void SwitchingNodeOrGameInvalidatesOldIdentityAndKeepsOriginalDeadline(
        string nextNode, string nextGame, string nextRelay)
    {
        var clock = new FakeClock { Seconds = 1 };
        var receiver = new LeaseReceiver(clock);
        var sessions = new Sessions(clock);

        var first = sessions.Observe(
            new Observation(1, UuState.Active, GameA, "A", 1, true, true, [RelayA]));
        Assert.True(receiver.Offer(first));
        Assert.True(Matches(receiver, first, GameA, RelayA));

        clock.Seconds = 3;
        var switched = sessions.Observe(
            new Observation(2, UuState.Active, nextGame, nextNode, 1, true, true, [nextRelay]));
        Assert.True(receiver.Offer(switched));
        Assert.True(Matches(receiver, switched, nextGame, nextRelay));
        Assert.False(Matches(receiver, first, GameA, RelayA));

        clock.Seconds = 6;
        Assert.True(Matches(receiver, switched, nextGame, nextRelay));
        clock.Seconds = 7;
        Assert.False(Matches(receiver, switched, nextGame, nextRelay));
    }
}
