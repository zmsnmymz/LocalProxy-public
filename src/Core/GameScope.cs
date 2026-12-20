namespace DshProxy.Core;

// Diagnostic only. The caller must have independent proof of the instance and the
// game. A process name is not such proof. Any named destination keeps its static policy.
public sealed record GameFlow(string Identity, long Generation, string Game, bool VerifiedInstance,
    Entry Entry, string Endpoint, string? Destination=null);

public static class GameScope
{
    public static bool Propose(Lease lease,long now,GameFlow flow) =>
        flow.Destination is null && flow.VerifiedInstance && flow.Generation>0 &&
        lease.Issuance is {} claim && ReferenceEquals(claim.Original,lease) &&
        claim.Generation==flow.Generation &&
        lease.WouldYield(now,flow.Identity,flow.Game,flow.Entry,flow.Endpoint);
}
