using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using DshProxy.Core;
using static DshProxy.Desktop.Proxy.Wire;

namespace DshProxy.Desktop.Proxy;

internal sealed partial class KernelJob
{
    internal void Adopt(Process child){
        Require(handle!=0&&child.Id!=Environment.ProcessId&&!child.HasExited&&AssignProcessToJobObject(handle,child.Handle));
    }
    internal static bool Image(Process p,string exe){
        int size=32768;
        var b=new System.Text.StringBuilder(size);
        return QueryFullProcessImageNameW(p.Handle,0,b,ref size)&&b.ToString().Equals(exe,StringComparison.OrdinalIgnoreCase);
    }
    internal bool Includes(Process child)=>handle!=0&&Running(child.SafeHandle)&&
        IsProcessInJob(child.SafeHandle,handle,out var inside)&&inside;
}

// An application-scoped listener. No challenge, bearer token, caller-supplied
// identity, process-name allowlist, native bypass or fallback to another gate.
internal sealed class SessionEntry : IAsyncDisposable
{
    sealed record Lease(Process Child,KernelJob Job,long Born,StandardGrant Grant){
        internal EventHandler? OnExit;
        internal void Close(){
            if(OnExit!=null)Child.Exited-=OnExit;
            Grant.Filter(null);
        }
    }
    readonly Dictionary<int,Lease> allowed=[];
    readonly HashSet<Task> workers=[];
    readonly object sync=new();
    readonly EntryGate gate;
    readonly AppOrigin origin;
    readonly TcpListener server;
    readonly CancellationTokenSource stop=new();
    readonly Task loop;
    internal readonly ProxyIdentity Identity;
    internal readonly int Port;
    internal int Unknown,Authenticated,Plain,Malformed,Failures,Exited;
    internal int Approved {get{lock(sync)return allowed.Count;}}
    internal bool Live=>gate.Applications==this&&!stop.IsCancellationRequested;

    // No live factory. The isolated station and its policy must agree before
    // any listen socket can exist. The ordinary entry keeps its original auth.
    internal SessionEntry(Connection session){
        gate=session.Gateway??throw new InvalidOperationException();
        origin=session.Station?.Application??throw new InvalidOperationException();
        Require(session.Layout?.Policy.Test==true&&session.Layout.Ports!=null&&gate.Applications==null&&
            !session.Busy&&!session.Stopping&&gate.Open&&Owner(gate.Port)==Environment.ProcessId);
        Identity=new();
        try{server=Listener();Port=Number(server);}
        catch{Identity.Dispose();throw;}
        gate.Applications=this;
        loop=Task.Run(Listen);
    }

    internal StandardGrant Approve(Process p,KernelJob job){
        Require(Live&&job.Includes(p)&&ClientIdentity.SameLogin(p));
        int pid=p.Id;
        var lease=new Lease(p,job,p.StartTime.ToFileTimeUtc(),new StandardGrant(gate,false,origin,false));
        lock(sync){
            Require(Live&&allowed.Count<8&&allowed.TryAdd(pid,lease));
        }
        void Gone(object? sender,EventArgs e){
            if(Remove(pid,lease))Interlocked.Increment(ref Exited);
        }
        try{
            lease.OnExit=Gone;p.Exited+=Gone;p.EnableRaisingEvents=true;
            Require(!p.HasExited&&Live);
            return lease.Grant;
        }catch{Remove(pid,lease);throw;}
    }
    bool Remove(int pid,Lease expected){
        lock(sync){
            if(!allowed.TryGetValue(pid,out var item)||!ReferenceEquals(item,expected))return false;
            allowed.Remove(pid);
        }
        expected.Close();
        return true;
    }
    internal void Revoke(StandardGrant grant){
        Lease? item;
        lock(sync)item=allowed.Values.FirstOrDefault(x=>x.Grant==grant);
        if(item!=null)Remove(item.Child.Id,item);
    }
    internal void RevokeAll(){
        Lease[] items;
        lock(sync){items=allowed.Values.ToArray();allowed.Clear();}
        foreach(var item in items)item.Close();
    }
    internal void Filter(Block[] rules){
        Lease[] items;
        lock(sync)items=allowed.Values.ToArray();
        foreach(var item in items)item.Grant.Filter(rules);
    }
    StandardGrant? Identify(int peer){
        try{
            if(!Live||peer<20000||Owner(Port,peer)!=Environment.ProcessId)return null;
            int pid=Owner(peer,Port);
            Lease? l;
            lock(sync)allowed.TryGetValue(pid,out l);
            if(l==null||l.Child.HasExited||l.Child.StartTime.ToFileTimeUtc()!=l.Born||
                !l.Job.Includes(l.Child)||!ClientIdentity.SameLogin(l.Child)||
                Owner(peer,Port)!=pid||Owner(Port,peer)!=Environment.ProcessId||l.Child.HasExited)return null;
            lock(sync)return Live&&allowed.TryGetValue(pid,out var again)&&ReferenceEquals(again,l)?l.Grant:null;
        }catch(Exception e)when(e is InvalidOperationException or InvalidDataException or Win32Exception or
            ArgumentException or UnauthorizedAccessException or System.Security.SecurityException){return null;}
    }
    internal bool Owns(StandardGrant grant,int peer)=>Identify(peer)==grant;
    async Task Listen(){
        try{
            while(Live){
                var c=await server.AcceptTcpClientAsync(stop.Token);
                lock(sync){
                    if(!Live||workers.Count>=32){c.Dispose();continue;}
                    var task=Task.Run(()=>Serve(c));
                    workers.Add(task);
                    _=task.ContinueWith(t=>{lock(sync)workers.Remove(t);},TaskScheduler.Default);
                }
            }
        }catch(Exception)when(!Live){}
        catch{Interlocked.Increment(ref Failures);stop.Cancel();RevokeAll();server.Stop();}
    }
    async Task Serve(TcpClient client){
        using(client)try{
            int peer=((IPEndPoint)client.Client.RemoteEndPoint!).Port;
            var grant=Identify(peer);
            // Unknown processes cannot even complete a proxy handshake.
            if(grant==null){Interlocked.Increment(ref Unknown);return;}
            using var wait=CancellationTokenSource.CreateLinkedTokenSource(stop.Token);
            wait.CancelAfter(10000);
            var ct=wait.Token;
            using var tls=new SslStream(client.GetStream());
            Interlocked.Increment(ref Identity.Attempts);
            await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions{
                ServerCertificate=Identity.Certificate,AllowRenegotiation=false,AllowTlsResume=false,
                EnabledSslProtocols=SslProtocols.Tls12|SslProtocols.Tls13
            },ct);
            Interlocked.Increment(ref Identity.Handshakes);
            Require(Owns(grant,peer)&&DateTimeOffset.UtcNow<Identity.Expires);
            var rows=(await Read(tls,ct,true,()=>Interlocked.Increment(ref Identity.Data))).Split("\r\n");
            Require(Owns(grant,peer));
            Interlocked.Increment(ref Authenticated);
            if(!SessionConnect.TryParse(rows,origin.NativePort,out string name)||SessionFixture.Kind(name)==""){
                if(rows[0].StartsWith("GET http://",StringComparison.Ordinal))Interlocked.Increment(ref Plain);
                else Interlocked.Increment(ref Malformed);
                await Send(tls,"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",ct);
                return;
            }
            await gate.ServeSession(this,grant,rows,tls,peer,stop.Token,ct);
        }catch(Exception e)when(e is IOException or SocketException or InvalidDataException or AuthenticationException or
            OperationCanceledException or CryptographicException or ArgumentException or Win32Exception or
            UnauthorizedAccessException or InvalidOperationException or NotSupportedException){
            if(Live)Interlocked.Increment(ref Failures);
        }
    }
    public async ValueTask DisposeAsync(){
        if(Interlocked.CompareExchange(ref gate.Applications,null,this)!=this)return;
        stop.Cancel();RevokeAll();server.Stop();
        try{
            await loop.ConfigureAwait(false);
            Task[] active;
            lock(sync)active=workers.ToArray();
            await Task.WhenAll(active).WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
        }finally{Identity.Dispose();stop.Dispose();}
    }
}
