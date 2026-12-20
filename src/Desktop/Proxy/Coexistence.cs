using System.Diagnostics;
using DshProxy.Runtime;

namespace DshProxy.Desktop.Proxy;

// No policy reference, manager, controller, node or credential. Scope applies for
// the whole lifetime of the gate, including before a UU hint, after loss and on error.
internal sealed class Coexistence(bool lab,Action notify)
{
    internal const int IntervalMs=2500;
    internal static readonly string FixtureName="uu-v12-"+Guid.NewGuid().ToString("N");
    sealed record Reading(string Presence,EntryClients? Clients,long Timestamp,DateTimeOffset Sampled);
    volatile Reading? last;
    internal volatile int Samples;
    internal volatile bool Closed;
    Reading? Recent{
        get{
            var r=last;
            return !Closed&&r!=null&&Environment.TickCount64-r.Timestamp is >=0 and <6000?r:null;
        }
    }
    internal string Presence=>Recent?.Presence??"unknown";
    internal EntryClients? Clients=>Recent?.Clients;
    internal object Status()=>new {native="unchanged",entry="authenticated_connect_only",uuProcess=Presence,
        explicitTraffic="existing_policy",handoff="unavailable",uuAcceleration="unknown",dynamicBypass=false};
    internal object Metrics(){
        var r=Recent;
        return new {sampledAt=r?.Sampled,scope="authenticated_external_tunnels",clients=r?.Clients,
            uuProcess=r?.Presence??"unknown",handoff="unavailable",uuAcceleration="unknown"};
    }
    internal string Summary(){
        var r=Recent;
        string signal=r?.Presence switch{
            "seen"=>"检测到 UU 同名进程，无法确认是否加速。",
            "not_seen"=>"本次未见 UU 进程。",_=>"UU 运行状态未知。"};
        var c=r?.Clients;
        string detail;
        if(c==null)detail="暂时无法核对入口应用。";
        else{
            List<string> items=[];
            if(c.UuHints>0)items.Add($"{c.UuHints} 条 UU 同名程序");
            if(c.GameHints>0)items.Add($"{c.GameHints} 条已知游戏");
            if(c.OtherApps+c.Unknown>0)items.Add($"{c.OtherApps+c.Unknown} 条其他或未识别程序");
            detail=items.Count>0?"代理入口的连接线索包括 "+string.Join("、",items)+"。":"";
        }
        return signal+detail+"已进入代理的连接无法转交 UU。如需改用 UU，请在相应应用中取消代理并重新连接。";
    }

    string ReadPresence(){
        // A synthetic session looks ONLY for its private test process, never a real client.
        var rows=Process.GetProcessesByName(lab?FixtureName:"uu");
        bool unavailable=false;
        try{
            using var here=Process.GetCurrentProcess();
            foreach(var p in rows){
                try{
                    if(!p.HasExited&&p.SessionId==here.SessionId)return "seen";
                }catch(Exception){unavailable=true;}
            }
            return unavailable?"unknown":"not_seen";
        }finally{foreach(var p in rows)p.Dispose();}
    }
    internal void Refresh(int port,Meter meter,Meter? local=null){
        long start=Environment.TickCount64;
        var now=DateTimeOffset.UtcNow;
        string signal="unknown";
        EntryClients? clients=null;
        try{signal=ReadPresence();}catch(Exception){}
        try{clients=EntryClients.Read(port,[..meter.AuthenticatedPeers(),..local?.AuthenticatedPeers()??[]]);}catch(Exception){}
        // Refresh the age labels on the same cadence, even if the process signal is unchanged.
        last=new(signal,clients,start,now);
        Samples++;
        try{notify();}catch(InvalidOperationException){}
    }
    internal void Clear(){last=null;Closed=true;}
}
