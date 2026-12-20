using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text.Json.Serialization;
using Microsoft.Win32.SafeHandles;

namespace DshProxy.Runtime;

public sealed record SocketCounts(int? TcpEstablished,int? UdpBindings,int? EntryConnections);
public sealed record GameInstance(int Slot,string Role,string State,SocketCounts Ipv4,SocketCounts Ipv6,
                                  string ProxyEvidence,string Reason)
{
    public string UdpRemote=>"unknown";
    public string Uu=>"unknown";
    internal static GameInstance Unknown(int slot,string reason)=>
        new(slot,"unknown",reason,new(null,null,null),new(null,null,null),"unknown",reason);
}
public sealed record GameReport(int Sequence,DateTimeOffset SampledAtUtc,string EntryKind,GameInstance[] Instances)
{
    public string Schema=>"game-sockets.v1";
    public DateTimeOffset ExpiresAtUtc=>SampledAtUtc.AddSeconds(5);
    [JsonIgnore] internal long StartMs {get;init;}=-1;
    public int RemainingMs(long nowMs)=>StartMs<0||nowMs<StartMs?0:(int)Math.Max(0,5000-(nowMs-StartMs));
    public GameReport At(long nowMs)=>RemainingMs(nowMs)>0 ? this :
        this with {Instances=Instances.Select(s=>GameInstance.Unknown(s.Slot,"expired")).ToArray()};
}

// Captures stay with their original process. Never attach to a later owner of the same PID.
internal sealed class GamePin(int pid,long? born=null)
{
    internal int Pid=>pid;
    internal string Role {get;private set;}="unknown";
    long? birth=born;
    string? terminal;
    [DllImport("kernel32.dll",SetLastError=true)]
    static extern SafeProcessHandle OpenProcess(uint access,bool inherit,int pid);
    [DllImport("kernel32.dll")]
    static extern bool GetProcessTimes(SafeProcessHandle process,out long created,out long exited,out long kernel,out long user);
    [DllImport("kernel32.dll")]
    static extern uint WaitForSingleObject(SafeProcessHandle process,uint timeout);

    internal string Verify(long? created,string failure="unavailable"){
        if(terminal!=null)return terminal;
        if(created==null)return terminal=failure;
        if(birth.HasValue&&birth!=created)return terminal="reused";
        birth=created;
        return "running";
    }
    internal string Check(bool classify){
        if(terminal!=null)return terminal;
        if(!OperatingSystem.IsWindows())return Verify(null);
        try{
            // Only QUERY_LIMITED_INFORMATION and SYNCHRONIZE. No debug privilege or process writes.
            using var handle=OpenProcess(0x101000,false,pid);
            if(handle.IsInvalid)return Verify(null,Marshal.GetLastPInvokeError()==87?"exited":"unavailable");
            if(!GetProcessTimes(handle,out long time,out _,out _,out _))return Verify(null);
            var state=Verify(DateTime.FromFileTimeUtc(time).Ticks);
            if(state!="running")return state;
            if(classify&&Role=="unknown"){
                using var p=Process.GetProcessById(pid);
                Role=GameRoles.Classify(p.ProcessName);
            }
            return WaitForSingleObject(handle,0) switch {258=>"running",0=>Verify(null,"exited"),_=>Verify(null)};
        }
        catch(ArgumentException){return Verify(null,"exited");}
        catch(Exception){return Verify(null);}
    }
}

// One explicit selection, bounded to eight instances. No observation of relatives,
// background thread, name-based selection, IPC or network traffic.
public sealed class GameProbe
{
    readonly GamePin[] subjects;
    readonly int port;
    readonly bool known;
    readonly GamePin? owner;
    ProcessKey? pinned;
    int sequence;
    GameProbe(GamePin[] subjects,GamePin? owner,int port,bool known){
        this.subjects=subjects;this.owner=owner;this.port=port;this.known=known;
    }
    static bool Number(string value,out int n)=>int.TryParse(value,NumberStyles.None,CultureInfo.InvariantCulture,out n)&&n>0;
    static bool Birth(string value,out long n)=>long.TryParse(value,NumberStyles.None,CultureInfo.InvariantCulture,out n)&&n>0&&n<=DateTime.MaxValue.Ticks;
    public static bool TryCreate(string[] args,out GameProbe? probe,out int samples){
        probe=null;samples=1;
        if(args.Length is <2 or >22)return false;
        List<GamePin> subjects=[];
        int port=0;
        GamePin? owner=null;
        bool known=false,count=false,json=false;
        for(int i=0;i<args.Length;i++){
            string key=args[i];
            if(key=="--json"&&!json){json=true;continue;}
            if(key=="--known-mihomo"&&port==0){port=10809;known=true;continue;}
            if(++i>=args.Length||args[i].Length>64)return false;
            var fields=args[i].Split(':');
            if(key=="--pid"&&subjects.Count<8&&fields.Length is 1 or 2&&Number(fields[0],out int pid)){
                long time=0;
                if(subjects.Any(s=>s.Pid==pid)||(fields.Length==2&&!Birth(fields[1],out time)))return false;
                subjects.Add(new(pid,time>0?time:null));
            }else if(key=="--entry"&&port==0&&fields.Length==3&&Number(fields[0],out port)&&port is >=1024 and <=65535&&
                     Number(fields[1],out int listener)&&Birth(fields[2],out long birth)){
                owner=new(listener,birth);
            }else if(key=="--samples"&&!count&&Number(args[i],out samples)&&samples<=5){
                count=true;
            }else return false;
        }
        if(subjects.Count==0)return false;
        probe=new(subjects.ToArray(),owner,port,known);
        return true;
    }

    int PinListener(){
        if(!known)return owner?.Check(false)=="running"?owner.Pid:0;
        try{
            var table=TcpOwner.Table();
            int listener=TcpOwner.Listener(table,10809);
            if(listener<=0||listener!=TcpOwner.Listener(table,9090))return 0;
            var key=ProcessKey.Pin(listener,false,pinned);
            if(pinned!=null&&pinned!=key)return 0;
            pinned=key;
            return listener;
        }catch(Exception){return 0;}
    }

    internal static GameInstance Summarize(int slot,int pid,string role,string state,int port,int ownerPid,
        GameSocketTable? t4,GameSocketTable? t6,GameSocketTable? u4,GameSocketTable? u6){
        if(state!="running")return GameInstance.Unknown(slot,state);
        bool eligible=role is "game" or "selected";
        SocketCounts Row(GameSocketTable? t,GameSocketTable? u)=>new(t?.Count(pid),u?.Count(pid),
            eligible&&port>0&&ownerPid>0?t?.Matches(pid,ownerPid,port):null);
        var v4=Row(t4,u4);var v6=Row(t6,u6);
        bool match=v4.EntryConnections>0||v6.EntryConnections>0;
        string reason=!eligible?"excluded_role":match?"socket_pair":port==0?"entry_not_pinned":
            ownerPid==0||ownerPid==pid?"entry_unverified":t4==null||t6==null?"partial_table":
            v4.EntryConnections==null&&v6.EntryConnections==null?"entry_unverified":"no_verified_pair";
        return new(slot,role,state,v4,v6,match?"matched":"unknown",reason);
    }

    public GameReport Sample(){
        long started=Environment.TickCount64;
        var stamp=DateTimeOffset.UtcNow;
        var selected=subjects.Where(s=>s.Check(true)=="running").Select(s=>s.Pid).ToHashSet();
        int listener=selected.Count==0?0:PinListener();
        GameSocketTable? Read(bool six,bool udp)=>selected.Count==0?null:
            GameSocketTable.Read(six,udp,selected,listener==0?0:port);
        var t4=Read(false,false);var t6=Read(true,false);
        var u4=Read(false,true);var u6=Read(true,true);
        if(listener!=0&&PinListener()!=listener)listener=0;
        var rows=subjects.Select((s,i)=>Summarize(i+1,s.Pid,s.Role,s.Check(false),port,listener,t4,t6,u4,u6)).ToArray();
        var result=new GameReport(++sequence,stamp,known?"pinned":owner==null?"none":"declared",rows){StartMs=started};
        return result.At(Environment.TickCount64);
    }
}
