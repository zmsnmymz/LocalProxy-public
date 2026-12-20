using System.Collections.Frozen;

namespace DshProxy.Core;

public enum UuState { Off, Open, Starting, Active, Switching, Uncertain, Stopped, Exited, Recovering }
public sealed record Observation(long At, UuState State, string Game = "", string Node = "", long Gen = 0,
    bool Verified = false, bool Correlated = false, string[]? Relays = null)
{
    // Only an in-process synthetic capture can carry provenance. The JSON path starts
    // with no evidence even when all the serialized fields describe an active game.
    internal Capture? Proof {get;}=State==UuState.Active&&Verified&&Correlated?new(At):null;
    [System.Text.Json.Serialization.JsonConstructor]
    public Observation():this(0,UuState.Off){}
}
public interface IObservations { IEnumerable<Observation> Read(); }
public interface IClock { long Seconds { get; } }
public sealed record Lease(UuState State, string Identity, string Game, long Until,
    IReadOnlySet<Host> Relays, int Overflow)
{
    // Only the original in-memory object can be claimed. Copies and deserialized data cannot re-arm it.
    internal Claim? Issuance { get; init; }
    internal sealed class Claim(CaptureBoundary origin,Capture capture,long generation,bool conflict)
    {
        static long serial;
        internal static long CurrentSerial=>Interlocked.Read(ref serial);
        internal readonly long Number=Interlocked.Increment(ref serial);
        internal readonly long Generation=generation;
        internal readonly bool Conflict=conflict;
        internal readonly Capture Evidence=capture;
        internal volatile bool Closed;
        internal Lease? Original;
        internal bool Open=>!Closed&&origin.Allows(Evidence);
        internal bool Take(Lease value,CaptureBoundary receiver,long restart,long now,bool floorOnly=false) =>
            ReferenceEquals(Original,value)&&Number>restart&&!Closed&&
            now>=Evidence.At&&now-Evidence.At<5&&
            (floorOnly ? origin.CanContribute(Evidence)&&receiver.CanContribute(Evidence)
                       : !Conflict&&origin.Allows(Evidence)&&receiver.Allows(Evidence))&&
            Evidence.Take();
    }
    public bool IsLive(long now) => State == UuState.Active && Until>=5 && now>=Until-5 && now<Until &&
        (Issuance==null||Issuance.Open&&ReferenceEquals(Issuance.Original,this));
    // Only a diagnostic proposal. No PAC or kernel generator accepts a lease.
    public bool WouldYield(long now, string identity, string verifiedGame, Entry source, string endpoint)
    {
        var h = Host.Parse(endpoint);
        return IsLive(now) && identity == Identity && verifiedGame == Game && source == Entry.Explicit
            && h.Port.HasValue && h.Kind is HostKind.IPv4 or HostKind.IPv6 && Relays.Contains(h);
    }
    public string Label => State switch
    {
        UuState.Off => "未运行", UuState.Open => "仅打开", UuState.Starting => "开始加速",
        UuState.Active => "证据充分（模拟）", UuState.Switching => "切换中", UuState.Uncertain => "不确定",
        UuState.Stopped => "停止加速", UuState.Exited => "意外退出", _ => "恢复中"
    };
}

public sealed class Sessions(IClock clock)
{
    readonly CaptureBoundary boundary=CaptureBoundary.For(clock);
    static Lease Empty(UuState state)=>new(state,"","",0,new HashSet<Host>(),0);
    Lease current=Empty(UuState.Off);
    long last=-1,generation;

    void Clear(){
        if(current.Issuance is {} c)c.Closed=true;
        current=Empty(UuState.Uncertain);
    }
    public Lease Current {
        get{lock(boundary){
            long now=boundary.Read(clock);
            if(now<0 || current.State==UuState.Active&&!current.IsLive(now))Clear();
            return current;
        }}
    }
    static bool Timely(Observation o,long now)=>o.At>=0&&o.At<=long.MaxValue-5&&now>=o.At&&now-o.At<5;

    // Pure display projection. Reading an archived frame never gives it a claim.
    public static Lease Project(Observation o,long now){
        if(!Timely(o,now))return Empty(UuState.Uncertain);
        if(o.State!=UuState.Active)return Empty(o.State);
        if(!o.Verified||!o.Correlated||o.Gen<=0||o.Node is not {Length: >0 and <=32}||
           !o.Node.All(char.IsAsciiLetterOrDigit)||o.Game is not ("WT" or "MD" or "Tarkov" or "R6" or "FH6" or "Kards" or "Limbus"))
            return Empty(UuState.Uncertain);
        var endpoints=(o.Relays??[]).Select(Host.Parse)
            .Where(h=>(h.Kind is HostKind.IPv4 or HostKind.IPv6)&&h.Port is >1024 and not 8764)
            .Distinct().ToArray();
        if(endpoints.Length==0)return Empty(UuState.Uncertain);
        return new(o.State,$"{o.Gen}-{o.Game}-{o.Node}-{o.At}",o.Game,o.At+5,
            endpoints.Take(256).ToFrozenSet(),Math.Max(0,endpoints.Length-256));
    }

    public Lease Observe(Observation o){
        lock(boundary){
            long now=boundary.Read(clock);
            Clear();
            if(!Timely(o,now)||o.At<last)return current;
            bool conflict=o.At==last;
            last=o.At;
            if(o.State!=UuState.Active){
                boundary.Withdraw(now);
                return current=Empty(o.State);
            }
            if(o.Proof is not {} proof||proof.At!=o.At||proof.Spent||!boundary.CanContribute(proof))return current;
            conflict|=!boundary.Allows(proof);
            var candidate=Project(o,now);
            if(candidate.State!=UuState.Active||o.Gen<generation||!proof.Bind(boundary,candidate))return current;

            // A valid tie is a withdrawal with a trusted generation, never a second grant.
            generation=o.Gen;
            var claim=new Lease.Claim(boundary,proof,generation,conflict);
            current=(conflict?Empty(UuState.Uncertain):candidate) with {Issuance=claim};
            claim.Original=current;
            return current;
        }
    }
}
