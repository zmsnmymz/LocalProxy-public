namespace DshProxy.Core;

public sealed record UuFacts(bool Detected, bool Possible, bool LocalBypass, bool Confirmed);

public static class UuConfidence
{
    public static UuFacts Assess(bool detected, bool localBypass, Observation? signal, long now, long generation,
        string game, string node, bool udpOnly, bool verifiedHandoff)
    {
        // Pure UDP carries the same evidence value as mixed traffic; it neither adds nor removes requirements.
        _ = udpOnly;
        var possible = detected && HasValidLeaseEvidence(signal, now, generation, game, node);
        var confirmed = possible && verifiedHandoff;
        // Program clue and local-rule hit are reported as independent facts and never infer acceleration alone.
        return new UuFacts(detected, possible, localBypass, confirmed);
    }

    static bool HasValidLeaseEvidence(Observation? signal, long now, long generation, string game, string node)
    {
        if (signal is null || generation <= 0 || signal.Gen != generation) return false;
        if (signal.State != UuState.Active || !signal.Verified || !signal.Correlated) return false;
        if (string.IsNullOrEmpty(game) || string.IsNullOrEmpty(node)) return false;
        if (signal.Game != game || signal.Node != node) return false;
        // Freshness is [0, 5) seconds, checked without signed-subtraction overflow.
        if (signal.At < 0 || now < signal.At) return false;
        if ((ulong)now - (ulong)signal.At >= 5) return false;
        // Sessions uses checked(At + 5); timestamps that overflow it cannot produce a valid lease.
        if (signal.At > long.MaxValue - 5) return false;
        var lease = Sessions.Project(signal,now);
        return lease.IsLive(now) && lease.Relays.Count > 0;
    }
}
