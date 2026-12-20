using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using DshProxy.Cli;
using DshProxy.Core;
using Microsoft.Win32.SafeHandles;
using static DshProxy.Desktop.Proxy.Wire;

namespace DshProxy.Desktop.Proxy;

internal static class ClientIdentity
{
    [DllImport("advapi32.dll",ExactSpelling=true)]
    static extern bool OpenProcessToken(SafeProcessHandle h,uint access,out SafeAccessTokenHandle token);
    [DllImport("advapi32.dll",ExactSpelling=true)]
    static extern bool GetTokenInformation(SafeAccessTokenHandle t,int kind,out Statistics info,int size,out int needed);
    [StructLayout(LayoutKind.Sequential)]
    struct Statistics {
        public long TokenId,AuthenticationId,ExpirationTime;
        public uint Type,Level,Charge,Available,Groups,Privileges;
        public long Modified;
    }
    static long Logon(SafeAccessTokenHandle t){
        int size=Marshal.SizeOf<Statistics>();
        Require(GetTokenInformation(t,10,out var info,size,out int bytes)&&bytes==size&&info.AuthenticationId!=0);
        return info.AuthenticationId;
    }
    internal static bool SameLogin(Process child){
        using var self=Process.GetCurrentProcess();
        if(child.Id==self.Id||child.SessionId!=self.SessionId||
            !OpenProcessToken(child.SafeHandle,8,out var token))return false;
        using(token)
        using(var user=WindowsIdentity.GetCurrent(TokenAccessLevels.Query))
        using(var other=new WindowsIdentity(token.DangerousGetHandle()))
            return user.User!=null&&other.User!=null&&user.User.Equals(other.User)&&Logon(user.AccessToken)==Logon(token);
    }
}

// One reviewed system curl child. The job has already verified its image
// before this grant is bound while the primary thread is still suspended.
internal sealed class ClientPermit(AppOrigin origin,ClientResolver resolver)
{
    internal AppOrigin Origin=>origin;
    Process? approved;
    KernelJob? job;
    long start;
    volatile bool revoked;
    internal int Refused;
    internal bool ProfileWithdrawn{get;private set;}
    internal readonly ConcurrentQueue<(string Host,string Windows,string Expected)> Choices=new();

    internal void Approve(Process child,KernelJob owner){
        Require(!revoked&&approved==null&&!child.HasExited&&ClientIdentity.SameLogin(child));
        job=owner;
        start=child.StartTime.ToFileTimeUtc();
        Require(Interlocked.CompareExchange(ref approved,child,null)==null);
    }
    internal bool Owns(int owner){
        try{
            var p=Volatile.Read(ref approved);
            if(!revoked&&p!=null&&owner==p.Id&&!p.HasExited&&p.StartTime.ToFileTimeUtc()==start&&
               ClientIdentity.SameLogin(p)&&!p.HasExited&&!revoked)return true;
        }catch(Exception e)when(e is InvalidOperationException or System.ComponentModel.Win32Exception or
            UnauthorizedAccessException or InvalidDataException or System.Security.SecurityException or ArgumentException){}
        Interlocked.Increment(ref Refused);
        return false;
    }
    internal void Revoke()=>revoked=true;
    // A running curl cannot retract its native profile. On a conflicting
    // local change end only the private approved job, never a process by name.
    internal bool RetireIfUnsafe(Block[] rules){
        if(resolver.Compatible(rules))return false;
        Revoke();
        var owned=Interlocked.Exchange(ref job,null);
        if(owned!=null){owned.Dispose();ProfileWithdrawn=true;}
        return true;
    }
    internal async Task<bool> Allow(string host,string action,CancellationToken ct){
        if(revoked||SessionFixture.Kind(host)=="")return false;
        string windows=await resolver.Resolve(host,ct);
        Choices.Enqueue((host,windows,action));
        return !revoked&&windows==action&&action is "general" or "dedicated";
    }
}

// The three PAC values are unconnected markers. No returned port is dialled.
// A separate TLS grant is the only route from a proxy instruction to business.
internal sealed class ClientResolver : IAsyncDisposable
{
    readonly WinPac win=new();
    readonly PacFixture file=new(PacFixture.Kind.Script);
    readonly PacFixture general=new(PacFixture.Kind.Challenge),dedicated=new(PacFixture.Kind.Challenge),deny=new(PacFixture.Kind.Deny);
    readonly Policy aliases;
    readonly Block[] blocks;
    readonly int port;
    internal int Hits=>file.Hits;
    internal int Missing=>file.Missing;
    internal int Stray=>general.Connections+dedicated.Connections+deny.Connections;
    internal ClientResolver(Policy policy,Block[] snapshot,int target){
        aliases=ClientPac.Fixture(policy);blocks=snapshot;port=target;
        Publish();
    }
    internal bool Compatible(Block[] rules)=>SessionFixture.Zones.All(z=>
        !ClientPac.NativeZone(aliases,z,blocks)||ClientPac.NativeZone(aliases,z,rules));
    internal void Publish(bool swap=false,bool absent=false,Block[]? alternate=null){
        file.Publish(absent?null:PacPlan.Candidate(aliases,swap?dedicated.Port:general.Port,
            swap?general.Port:dedicated.Port,deny.Port,alternate??blocks));
        file.Advance();
    }
    internal async Task<string> Resolve(string host,CancellationToken ct){
        Require(SessionFixture.Kind(host)!=""||SessionFixture.Zones.Contains(host));
        try{
            var answer=await win.Resolve(file.Script,$"https://{host}:{port}/",ct);
            return ClientPac.Match(answer.Routes,answer.Error,general.Port,dedicated.Port,deny.Port);
        }catch(TimeoutException){return "refuse";}
    }
    internal async Task<string> NativeProfile(CancellationToken ct){
        var names=new List<string>();
        foreach(string zone in SessionFixture.Zones){
            if(!ClientPac.NativeZone(aliases,zone,blocks))continue;
            if(await Resolve(zone,ct)!="native"||await Resolve("v16-000000000000."+zone,ct)!="native")
                throw new InvalidDataException();
            names.Add(zone);
        }
        return string.Join(",",names);
    }
    public async ValueTask DisposeAsync(){
        win.Dispose();
        await file.DisposeAsync();await general.DisposeAsync();await dedicated.DisposeAsync();await deny.DisposeAsync();
    }
}
