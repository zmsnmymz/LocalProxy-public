namespace DshProxy.Core;

public enum RunState { Starting, Ready, Waiting, Degraded, Pausing, Paused, Exited }
public enum Issue { None, Process, Owner, Listener, Handshake, Rules, Business, Heartbeat, PauseFailed, Network }
public sealed record Probe(bool Process=true, bool Owned=true, bool Mixed=true, bool Control=true,
    bool Handshake=true, bool Rules=true, bool Business=true, bool Heartbeat=true, bool Network=true)
{
    public Issue Check() => !Network ? Issue.Network : !Process ? Issue.Process : !Owned ? Issue.Owner :
        !Mixed || !Control ? Issue.Listener : !Handshake ? Issue.Handshake : !Rules ? Issue.Rules :
        !Heartbeat ? Issue.Heartbeat : !Business ? Issue.Business : Issue.None;
}
public sealed record Lifecycle(RunState State=RunState.Starting, Issue Issue=Issue.None, int Attempts=0, long? NextMs=null)
{
    public Lifecycle Check(long atMs, Probe p)
    {
        if(State is RunState.Paused or RunState.Pausing or RunState.Exited) return this;
        var problem=p.Check();
        if(problem==Issue.None) return new(RunState.Ready);
        if(problem is Issue.Owner or Issue.Network || Attempts>=4) return new(RunState.Degraded,problem,Attempts);
        if(atMs<NextMs) return this;
        return new(RunState.Waiting,problem,Attempts+1,checked(atMs+(500L<<Attempts)));
    }
    public Lifecycle NetworkChanged() => State is RunState.Paused or RunState.Pausing or RunState.Exited ? this : new();
    public Lifecycle Exit() => new(RunState.Exited);
}
public sealed record Identity(string Path, string Arguments, long Birth, Guid Owner)
{
    public bool Matches(Identity other) => this==other && Owner!=Guid.Empty && Birth>0 && Path.Length>0;
}

public sealed record Trust(string Name, bool ValidChain, bool NameMatches, bool TimeValid, bool SkipVerify=false)
{
    public bool Allowed => !SkipVerify && ValidChain && NameMatches && TimeValid;
}
public sealed record Upstreams(IReadOnlyList<Trust> Members, string? Selected=null)
{
    public string? FirstEligible => Members.FirstOrDefault(x=>x.Allowed)?.Name;
    public Upstreams Select(string desired,string readback)
    {
        if(readback!=desired || Members.Count(x=>x.Name==desired)!=1 ||
            !Members.Single(x=>x.Name==desired).Allowed) return this;
        return this with{Selected=desired};
    }
}

public sealed record Device(string Id,string Network,string Adapter,bool Private,bool CanAuthenticate, bool Authorized);
public sealed record Sharing(bool Enabled,string Id,string Network,string Adapter)
{
    public bool Allows(Device d) => Enabled && d.Private && d.CanAuthenticate && d.Authorized &&
        !string.IsNullOrWhiteSpace(Id) && !string.IsNullOrWhiteSpace(Network) && !string.IsNullOrWhiteSpace(Adapter) &&
        Id==d.Id && Network==d.Network && Adapter==d.Adapter;
}
