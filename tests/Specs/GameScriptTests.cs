using DshProxy.Core;
using Xunit;

namespace DshProxy.Specs;

public sealed class GameScriptTests
{
    static string Relay(Observation o) => Assert.Single(o.Relays!);
    static void AssertCleared(Observation o, long at, UuState state)
    {
        Assert.Equal((at, state, "", "", 0L), (o.At, o.State, o.Game, o.Node, o.Gen));
        Assert.False(o.Verified || o.Correlated);
        Assert.Empty(o.Relays!);
    }
    static void AssertActive(Observation o, long at, string game, string node, long gen, string relay)
    {
        Assert.Equal((at, UuState.Active, game, node, gen), (o.At, o.State, o.Game, o.Node, o.Gen));
        Assert.True(o.Verified && o.Correlated);
        Assert.Equal(relay, Relay(o));
    }

    [Fact]
    public void NormalSequence()
    {
        var s = new GameScript();
        Assert.Equal(new Observation(0, UuState.Open), s.Current);
        AssertActive(s.Apply(GameAction.Start), 1, "WT", "A", 1, "192.0.2.40:41001");
        AssertActive(s.Apply(GameAction.SwitchNode), 2, "WT", "B", 1, "192.0.2.41:41002");
        AssertActive(s.Apply(GameAction.SwitchNode), 3, "WT", "A", 1, "192.0.2.40:41001");
        AssertActive(s.Apply(GameAction.SwitchGame), 4, "MD", "A", 1, "192.0.2.42:41003");
        AssertActive(s.Apply(GameAction.SwitchNode), 5, "MD", "B", 1, "192.0.2.43:41004");
        AssertActive(s.Apply(GameAction.SwitchGame), 6, "WT", "A", 1, "192.0.2.40:41001");
        AssertActive(s.Current, 6, "WT", "A", 1, "192.0.2.40:41001");
    }

    [Fact]
    public void CancelClearsAndSwitchingDoesNotReactivate()
    {
        var s = new GameScript();
        s.Apply(GameAction.Start);
        s.Apply(GameAction.SwitchNode);
        AssertCleared(s.Apply(GameAction.Cancel), 3, UuState.Stopped);
        AssertCleared(s.Apply(GameAction.SwitchNode), 4, UuState.Stopped);
        AssertCleared(s.Apply(GameAction.SwitchGame), 5, UuState.Stopped);
        AssertActive(s.Apply(GameAction.Start), 6, "WT", "A", 2, "192.0.2.40:41001");
    }

    [Fact]
    public void CrashThenReopenGetsNewGeneration()
    {
        var s = new GameScript();
        var first = s.Apply(GameAction.Start);
        s.Apply(GameAction.SwitchGame);
        AssertCleared(s.Apply(GameAction.Crash), 3, UuState.Exited);
        AssertCleared(s.Apply(GameAction.SwitchGame), 4, UuState.Exited);
        var second = s.Apply(GameAction.Start);
        Assert.NotEqual(first.Gen, second.Gen);
        AssertActive(second, 5, "WT", "A", 2, "192.0.2.40:41001");
    }

    [Fact]
    public void InactiveSwitchesOnlyAdvanceTime()
    {
        var s = new GameScript();
        foreach (var action in new[] { GameAction.SwitchNode, GameAction.SwitchGame, GameAction.SwitchNode })
        {
            var o = s.Apply(action);
            Assert.Equal(UuState.Open, o.State);
            Assert.Equal(("", "", 0L), (o.Game, o.Node, o.Gen));
            Assert.False(o.Verified || o.Correlated);
            Assert.Null(o.Relays);
        }
        Assert.Equal((3L, UuState.Open), (s.Current.At, s.Current.State));
    }

    [Fact]
    public void ScriptsAreIsolated()
    {
        var a = new GameScript();
        var b = new GameScript();
        Assert.Equal(1L, a.Apply(GameAction.Start).Gen);
        Assert.Equal(1L, b.Apply(GameAction.Start).Gen);
        a.Apply(GameAction.SwitchGame);
        a.Apply(GameAction.SwitchNode);
        AssertActive(b.Apply(GameAction.SwitchNode), 2, "WT", "B", 1, "192.0.2.41:41002");
        AssertActive(a.Current, 3, "MD", "B", 1, "192.0.2.43:41004");
        Assert.Equal(new Observation(0, UuState.Open), new GameScript().Current);
        AssertActive(b.Apply(GameAction.SwitchGame), 3, "MD", "A", 1, "192.0.2.42:41003");
        AssertActive(a.Current, 3, "MD", "B", 1, "192.0.2.43:41004");
    }

    [Fact]
    public void ReturnedArraysDoNotAliasInternalState()
    {
        var s = new GameScript();
        var first = s.Apply(GameAction.Start);
        var current = s.Current;
        Assert.NotSame(first.Relays, current.Relays);
        Assert.NotSame(s.Current.Relays, s.Current.Relays);
        first.Relays![0] = "203.0.113.9:1";
        current.Relays![0] = "203.0.113.9:2";
        Assert.Equal("192.0.2.40:41001", Relay(s.Current));
        var second = s.Apply(GameAction.SwitchNode);
        Assert.Equal("192.0.2.41:41002", Relay(second));
        Assert.NotSame(first.Relays, second.Relays);
        Assert.Equal("192.0.2.40:41001", Relay(s.Apply(GameAction.SwitchNode)));
        Assert.Equal("192.0.2.40:41001", Relay(s.Current));
    }
}
