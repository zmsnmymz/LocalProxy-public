using DshProxy.Core;
using Xunit;

namespace DshProxy.Specs;

public sealed class UuConfidenceTests
{
    const string Relay = "203.0.113.1:4500";

    static Observation Signal(long at = 10, long gen = 1, string game = "WT", string node = "a",
        UuState state = UuState.Active, bool verified = true, bool correlated = true, string[]? relays = null)
        => new(at, state, game, node, gen, verified, correlated, relays ?? [Relay]);

    static UuFacts Good(bool detected = true, bool localBypass = false, Observation? signal = null,
        long now = 11, long generation = 1, string game = "WT", string node = "a",
        bool udpOnly = false, bool verifiedHandoff = true)
        => UuConfidence.Assess(detected, localBypass, signal ?? Signal(), now, generation, game, node,
            udpOnly, verifiedHandoff);

    [Fact]
    public void PureUdpHasSameEvidenceValueAsMixedTraffic()
    {
        var mixed = Good(udpOnly: false);
        var udp = Good(udpOnly: true);
        Assert.Equal(mixed, udp);
        Assert.True(udp.Detected);
        Assert.True(udp.Possible);
        Assert.False(udp.LocalBypass);
        Assert.True(udp.Confirmed);
    }

    [Fact]
    public void SwitchingGameBreaksPossibleAndConfirmed()
    {
        var facts = UuConfidence.Assess(true, false, Signal(game: "WT"), 11, 1, "MD", "a", false, true);
        Assert.True(facts.Detected);
        Assert.False(facts.Possible);
        Assert.False(facts.Confirmed);

        var unsupported = UuConfidence.Assess(true, false, Signal(game: "Unknown"), 11, 1, "Unknown", "a", false, true);
        Assert.False(unsupported.Possible);
        Assert.False(unsupported.Confirmed);

        var matched = Good(game: "MD", signal: Signal(game: "MD"));
        Assert.True(matched.Possible);
        Assert.True(matched.Confirmed);
    }

    [Fact]
    public void SwitchingNodeBreaksPossibleAndConfirmed()
    {
        var facts = UuConfidence.Assess(true, false, Signal(node: "a"), 11, 1, "WT", "b", false, true);
        Assert.True(facts.Detected);
        Assert.False(facts.Possible);
        Assert.False(facts.Confirmed);

        var matched = Good(node: "b", signal: Signal(node: "b"));
        Assert.True(matched.Possible);
        Assert.True(matched.Confirmed);
    }

    [Fact]
    public void RestartOrGenerationMismatchBreaksEvidence()
    {
        Assert.False(Good(signal: Signal(gen: 1), generation: 2).Possible);
        Assert.False(Good(signal: Signal(gen: 2), generation: 1).Possible);
        Assert.False(Good(signal: Signal(gen: 0), generation: 0).Possible);
        Assert.False(Good(signal: Signal(gen: 0), generation: 1).Possible);
        Assert.False(Good(signal: Signal(gen: 1), generation: 0).Possible);
        Assert.False(Good(signal: Signal(gen: -1), generation: -1).Possible);
        Assert.False(Good(signal: Signal(gen: 1), generation: 2, verifiedHandoff: true).Confirmed);

        var restarted = Good(signal: Signal(gen: 2), generation: 2);
        Assert.True(restarted.Possible);
        Assert.True(restarted.Confirmed);
    }

    [Fact]
    public void FreshnessWindowIsHalfOpenZeroToFiveSeconds()
    {
        Assert.True(Good(now: 10, signal: Signal(at: 10)).Possible);
        Assert.True(Good(now: 14, signal: Signal(at: 10)).Possible);
        Assert.False(Good(now: 15, signal: Signal(at: 10)).Possible);
        Assert.False(Good(now: 16, signal: Signal(at: 10)).Possible);
        Assert.False(Good(now: 15, signal: Signal(at: 10), verifiedHandoff: true).Confirmed);
        Assert.True(Good(now: 0, signal: Signal(at: 0)).Possible);
        Assert.True(Good(now: 4, signal: Signal(at: 0)).Possible);
    }

    [Fact]
    public void FutureSignalIsRejected()
    {
        Assert.False(Good(now: 9, signal: Signal(at: 10)).Possible);
        Assert.False(Good(now: 0, signal: Signal(at: 1)).Possible);
        Assert.False(Good(now: -1, signal: Signal(at: 0)).Possible);
        Assert.False(Good(now: 9, signal: Signal(at: 10), verifiedHandoff: true).Confirmed);
    }

    [Fact]
    public void CluesAndLocalBypassAreIndependentFactsThatNeverInferAcceleration()
    {
        // Program clue alone.
        var detectedOnly = UuConfidence.Assess(true, false, null, 11, 1, "WT", "a", false, true);
        Assert.True(detectedOnly.Detected);
        Assert.False(detectedOnly.Possible);
        Assert.False(detectedOnly.Confirmed);

        // Local bypass alone.
        var bypassOnly = UuConfidence.Assess(false, true, null, 11, 1, "WT", "a", false, true);
        Assert.False(bypassOnly.Detected);
        Assert.False(bypassOnly.Possible);
        Assert.True(bypassOnly.LocalBypass);
        Assert.False(bypassOnly.Confirmed);

        // Both clues without signal.
        var cluesOnly = UuConfidence.Assess(true, true, null, 11, 1, "WT", "a", false, true);
        Assert.False(cluesOnly.Possible);
        Assert.False(cluesOnly.Confirmed);

        // Local bypass never replaces independent verification evidence.
        var bypassNoHandoff = UuConfidence.Assess(true, true, Signal(), 11, 1, "WT", "a", false, false);
        Assert.True(bypassNoHandoff.Possible);
        Assert.True(bypassNoHandoff.LocalBypass);
        Assert.False(bypassNoHandoff.Confirmed);

        // Detection flag is required even with a valid signal and handoff.
        var notDetected = UuConfidence.Assess(false, false, Signal(), 11, 1, "WT", "a", false, true);
        Assert.False(notDetected.Detected);
        Assert.False(notDetected.Possible);
        Assert.False(notDetected.Confirmed);

        // Independent handoff alone cannot confirm without possible evidence.
        var handoffOnly = UuConfidence.Assess(true, false, Signal(correlated: false), 11, 1, "WT", "a", false, true);
        Assert.False(handoffOnly.Possible);
        Assert.False(handoffOnly.Confirmed);

        // Local bypass is reported verbatim and does not block full independent confirmation.
        var full = UuConfidence.Assess(true, true, Signal(), 11, 1, "WT", "a", false, true);
        Assert.True(full.Detected);
        Assert.True(full.Possible);
        Assert.True(full.LocalBypass);
        Assert.True(full.Confirmed);
    }

    [Fact]
    public void MissingOrInvalidEvidenceIsRejected()
    {
        Assert.False(UuConfidence.Assess(true, false, null, 11, 1, "WT", "a", false, true).Possible);
        Assert.False(Good(signal: Signal(state: UuState.Off)).Possible);
        Assert.False(Good(signal: Signal(state: UuState.Switching)).Possible);
        Assert.False(Good(signal: Signal(state: UuState.Uncertain)).Possible);
        Assert.False(Good(signal: Signal(verified: false)).Possible);
        Assert.False(Good(signal: Signal(correlated: false)).Possible);
        Assert.False(Good(signal: Signal(relays: [])).Possible);
        Assert.False(Good(signal: new Observation(10, UuState.Active, "WT", "a", 1, true, true, null)).Possible);
        Assert.False(Good(signal: Signal(game: "")).Possible);
        Assert.False(Good(signal: Signal(node: "")).Possible);
        Assert.False(Good(game: "").Possible);
        Assert.False(Good(node: "").Possible);
        Assert.False(Good(signal: Signal(node: "bad node")).Possible);
        Assert.False(Good(signal: Signal(node: "bad-node")).Possible);
        Assert.False(Good(signal: Signal(node: new string('a', 33))).Possible);
        Assert.False(Good(signal: Signal(relays: ["openai.com:4500"])).Possible);
        Assert.False(Good(signal: Signal(relays: ["10.0.0.1:4500"])).Possible);
        Assert.False(Good(signal: Signal(relays: ["203.0.113.1:1024"])).Possible);
        Assert.False(Good(signal: Signal(relays: ["203.0.113.1:8764"])).Possible);
        Assert.False(Good(signal: Signal(relays: ["203.0.113.1"])).Possible);
        Assert.False(Good(signal: Signal(relays: ["not a host:4500"])).Possible);
        Assert.False(Good(signal: Signal(relays: ["203.0.113.1:8764", "openai.com:4500"]), verifiedHandoff: true).Confirmed);
    }

    [Fact]
    public void RelayAndNodeFormatBoundariesFollowSessions()
    {
        Assert.True(Good(signal: Signal(relays: ["203.0.113.1:1025"])).Possible);
        Assert.True(Good(signal: Signal(relays: ["203.0.113.1:65535"])).Possible);
        Assert.True(Good(signal: Signal(relays: ["[2001:db8::1]:4500"])).Possible);
        Assert.True(Good(node: new string('a', 32), signal: Signal(node: new string('a', 32))).Possible);
        Assert.True(Good(node: "Node9", signal: Signal(node: "Node9")).Possible);
        Assert.True(Good(signal: Signal(relays: ["203.0.113.1:8765"])).Possible);
    }

    [Fact]
    public void OverflowAndExtremeLongBoundariesDoNotThrow()
    {
        // At + 5 would overflow; must reject without throwing.
        Assert.False(Good(now: long.MaxValue - 4, signal: Signal(at: long.MaxValue - 4)).Possible);
        Assert.False(Good(now: long.MaxValue - 3, signal: Signal(at: long.MaxValue - 4)).Possible);
        Assert.False(Good(now: long.MaxValue - 4, signal: Signal(at: long.MaxValue - 4), verifiedHandoff: true).Confirmed);
        Assert.False(Good(now: long.MaxValue, signal: Signal(at: long.MaxValue - 4)).Possible);

        // At + 5 == long.MaxValue is representable and now is within the half-open window.
        Assert.True(Good(now: long.MaxValue - 5, signal: Signal(at: long.MaxValue - 5)).Possible);
        Assert.True(Good(now: long.MaxValue - 1, signal: Signal(at: long.MaxValue - 5)).Possible);
        Assert.False(Good(now: long.MaxValue, signal: Signal(at: long.MaxValue - 5)).Possible);

        // Huge elapsed gap must not wrap around into the fresh window.
        Assert.False(Good(now: long.MaxValue, signal: Signal(at: 0)).Possible);
        Assert.False(Good(now: long.MaxValue, signal: Signal(at: 1)).Possible);

        // Negative timestamps are never fresh evidence.
        Assert.False(Good(now: 0, signal: Signal(at: -1)).Possible);
        Assert.False(Good(now: -5, signal: Signal(at: -5)).Possible);

        // Extreme positive generation is a valid non-zero generation.
        var maxGen = Good(now: 11, signal: Signal(gen: long.MaxValue), generation: long.MaxValue);
        Assert.True(maxGen.Possible);
        Assert.True(maxGen.Confirmed);
        Assert.False(Good(now: 11, signal: Signal(gen: long.MaxValue - 1), generation: long.MaxValue).Possible);
    }

    [Fact]
    public void AssessmentIsPureAndRepeatable()
    {
        var signal = Signal();
        var first = UuConfidence.Assess(true, false, signal, 11, 1, "WT", "a", false, true);
        var second = UuConfidence.Assess(true, false, signal, 11, 1, "WT", "a", false, true);
        Assert.Equal(first, second);
        Assert.Equal(new UuFacts(true, true, false, true), first);
        Assert.Equal(UuConfidence.Assess(true, false, signal, 11, 1, "WT", "a", false, true), first);
    }

    [Fact]
    public void ManyRelaysOverflowButKeepLeaseValid()
    {
        var relays = Enumerable.Range(4500, 300).Select(n => $"203.0.113.1:{n}").ToArray();
        var facts = Good(signal: Signal(relays: relays));
        Assert.True(facts.Possible);
        Assert.True(facts.Confirmed);
        var lease = new Sessions(new FixedClock(11)).Observe(Signal(relays: relays));
        Assert.Equal(44, lease.Overflow);
        Assert.Equal(256, lease.Relays.Count);
    }

    sealed class FixedClock(long seconds) : IClock
    {
        public long Seconds { get; } = seconds;
    }
}
