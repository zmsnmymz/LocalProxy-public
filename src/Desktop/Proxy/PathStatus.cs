using DshProxy.Core;
using static DshProxy.Desktop.Proxy.Wire;
namespace DshProxy.Desktop.Proxy;

internal sealed record PathStatus(bool Listening,GroupStatus General,GroupStatus Dedicated);
internal sealed record GroupStatus(bool Accepting,string Target,DateTimeOffset? CheckedAt,string Traffic,
    DateTimeOffset? LastResponseAt,long? FirstResponseMs,DateTimeOffset? LastUnansweredAt,int Waiting,int Slow,
    string Scope="authenticated_payload",string ApplicationSuccess="unknown");

// One independent stream of evidence per selection. Handshakes, verification
// probes and data from previous selections cannot make a new selection healthy.
internal sealed class PathWindow
{
    readonly object sync=new();
    readonly HashSet<Exchange> waiting=[];
    long? response,unanswered,firstMs;
    DateTimeOffset? responseAt,unansweredAt;
    internal sealed class Exchange(PathWindow window)
    {
        internal long? First;
        volatile bool matched;
        long lastBeat;
        public void Seen(bool sent){
            if(sent&&First!=null||matched&&(sent||Environment.TickCount64-lastBeat<1000))return;
            lock(window.sync){
                var now=Environment.TickCount64;
                if(sent){
                    if(First==null){First=now;window.waiting.Add(this);}
                }else if(First is long start){
                    if(!matched){window.waiting.Remove(this);window.firstMs=now-start;matched=true;}
                    lastBeat=now;window.response=now;window.responseAt=DateTimeOffset.UtcNow;
                }
            }
        }
        public void End(){
            lock(window.sync){
                if(window.waiting.Remove(this)){
                    window.unanswered=Environment.TickCount64;window.unansweredAt=DateTimeOffset.UtcNow;
                }

            }
        }
    }
    public GroupStatus View(bool open,DateTimeOffset? target){
        lock(sync){
            long now=Environment.TickCount64;
            var delays=waiting.Select(x=>now-x.First!.Value).ToArray();
            long? oldest=delays.Length==0?null:delays.Max();
            bool missing=unanswered!=null&&now-unanswered<PathEvidence.RecentMs;
            string activity=PathEvidence.Traffic(now-response,oldest,missing);
            long? age=target.HasValue?(long)(DateTimeOffset.UtcNow-target.Value).TotalMilliseconds:null;
            return new(open,PathEvidence.Probe(age),target,activity,responseAt,firstMs,unansweredAt,
                delays.Length,delays.Count(x=>x>=PathEvidence.WaitMs));
        }
    }
}
internal sealed partial class Connection
{
    internal PathStatus Paths(){
        var gate=Gateway;
        bool listening=false;
        if(gate!=null&&!Stopping){
            try{listening=Owner(gate.Port)==Environment.ProcessId;}catch{ /* No evidence of a live listener. */ }
        }
        return new(listening,
            (gate?.OrdinaryWindow??new()).View(listening&&gate!.Open,VerifiedAt),
            (gate?.PrivateWindow??new()).View(listening&&gate!.AiOpen,AiVerifiedAt));
    }
}
