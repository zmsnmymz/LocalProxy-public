using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using DshProxy.Core;
using static DshProxy.Desktop.Proxy.Wire;
namespace DshProxy.Desktop.Proxy;

internal sealed class StandardGrant
{
    internal readonly ProxyIdentity? Identity;
    internal string User=>Identity==null?"v2-auto":"v2-secure";
    internal readonly string Password=SwitchCore.RandomHex();
    internal string Basic=>SwitchCore.Basic(User+":"+Password);
    internal readonly Meter Local=new();
    internal int Relay,General,AI,Denied,RejectedHello;
    internal readonly bool Persistent;
    internal readonly AppOrigin? Lab;
    internal readonly ClientPermit? Permit;
    readonly int port;
    readonly byte[] key;
    readonly object sync=new();
    readonly Dictionary<CancellationTokenSource,string> active=[];
    bool revoked;
    int pid;
    long started;
    internal StandardGrant(EntryGate gate,bool remember,AppOrigin? lab,bool secure,ClientPermit? permit=null){
        if(permit!=null)Require(secure&&lab!=null&&!remember&&permit.Origin==lab);
        Permit=permit;
        if(secure)Identity=new();
        port=gate.Port;Persistent=remember;Lab=lab;
        key=SHA256.HashData(Encoding.ASCII.GetBytes(gate.Password));
    }
    internal bool Matches(EntryGate gate,AppOrigin? lab)=>port==gate.Port&&Lab==lab&&
        CryptographicOperations.FixedTimeEquals(key,SHA256.HashData(Encoding.ASCII.GetBytes(gate.Password)));
    internal bool Bind(int peer,int local){
        try{
            int owner=Owner(peer,local);
            if(local!=port||owner<=0||owner==Environment.ProcessId||Permit!=null&&!Permit.Owns(owner))return false;
            using var p=Process.GetProcessById(owner);
            using var desktop=Process.GetCurrentProcess();
            long born=p.StartTime.ToFileTimeUtc();
            if(p.SessionId!=desktop.SessionId||p.HasExited||Owner(peer,local)!=owner)return false;
            lock(sync){
                if(revoked)return false;
                if(pid==0){pid=owner;started=born;}
                return pid==owner&&started==born;
            }
        }catch{return false;}
    }
    internal bool Attach(CancellationTokenSource flow,string name){
        lock(sync){
            if(revoked)return false;
            active.Add(flow,name);return true;
        }
    }
    internal void End(CancellationTokenSource flow){lock(sync)active.Remove(flow);}
    internal void Filter(Block[]? rules){
        CancellationTokenSource[] close;
        lock(sync){
            if(rules==null){revoked=true;Permit?.Revoke();}
            close=active.Where(pair=>rules==null||rules.Any(b=>b.Domain.Equals(pair.Value,StringComparison.OrdinalIgnoreCase)||
                b.Kind=="suffix"&&pair.Value.EndsWith("."+b.Domain,StringComparison.OrdinalIgnoreCase))).Select(x=>x.Key).ToArray();
        }
        foreach(var flow in close)try{flow.Cancel();}catch(ObjectDisposedException){}
        if(rules==null)Identity?.Dispose();
    }
    internal object Snapshot(bool attached){
        lock(sync)return new{state=!attached?"suspended":pid==0?"waiting":"bound",oneProcess=true,
            scope="https_connect_443",applicationNative=false,fallback=false,until=Persistent?"fixed_port_desktop":"connection",
            care=EntryCare.Describe(true,Identity!=null,Persistent),
            transport=Identity==null?"http":"https",validUntil=Identity?.Expires,
            tls=Identity==null?null:new{attempts=Identity.Attempts,handshakes=Identity.Handshakes,authenticated=Identity.Authenticated},
            active=active.Count,relay=Relay,relayUpload=Local.Upload,relayDownload=Local.Download,
            general=General,dedicated=AI,denied=Denied,invalidTls=RejectedHello};
    }
}

internal sealed partial class Connection
{
    internal StandardGrant? Standard {get;private set;}
    internal object StandardStatus()=>Standard?.Snapshot(Gateway?.Standard!=null)??
        new{state="off",transport="off",oneProcess=true,scope="https_connect_443",applicationNative=false,fallback=false};
    internal StandardGrant PermitStandard(bool secure=false,ClientPermit? permit=null){
        var gate=Gateway??throw new InvalidOperationException();
        Require(Standard==null&&!Busy&&!Stopping&&(gate.Open||gate.AiOpen)&&Layout!=null&&
            Core?.Intact()==true&&Owner(gate.Port)==Environment.ProcessId);
        var fixture=Station?.Application;
        Require(Layout!.Policy.Test==(fixture!=null)&&Layout.Policy.Test==(Station!=null));
        Standard=new(gate,permit==null&&Layout.Port>0&&AppKey!=null,fixture,secure,permit);
        gate.Standard=Standard;return Standard;
    }
    internal void RevokeStandard(){
        if(Gateway!=null)Gateway.Standard=null;
        var grant=Standard;Standard=null;grant?.Filter(null);
    }
    void RefreshStandard(){
        if(Standard==null||Gateway==null)return;
        if(!Standard.Matches(Gateway,Station?.Application)){RevokeStandard();return;}
        if(!Stopping&&(Gateway.Open||Gateway.AiOpen))Gateway.Standard=Standard;
    }
}
