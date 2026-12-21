using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using DshProxy.Core;
using static DshProxy.Desktop.Proxy.Wire;
namespace DshProxy.Desktop.Proxy;

internal static class ClientWire
{
    internal static async Task Establish(TcpClient c,string authority,string basic,CancellationToken ct){
        var s=c.GetStream();
        await Send(s,$"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Authorization: Basic {basic}\r\n\r\n",ct);
        var headers=await Read(s,ct,true);
        Require(headers.Split(' ')[1]=="200");
    }
    // Single new CONNECT and verified HTTPS response. Never uses the OS proxy or follows redirects.
    internal static async Task CheckTarget(EntryGate gate,CancellationToken ct){
        using var tunnel=await gate.Probe(ct);
        await CheckHttps(tunnel,ct);
    }
    internal static async Task CheckHttps(TcpClient tunnel,CancellationToken ct){
        using var tls=new SslStream(tunnel.GetStream(),false);
        await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions{TargetHost="example.com"},ct);
        await Send(tls,"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\nAccept-Encoding: identity\r\n\r\n",ct);
        var header=await Read(tls,ct,true);
        Require(header.StartsWith("HTTP/1.1 200 ",StringComparison.Ordinal) || header.StartsWith("HTTP/1.0 200 ",StringComparison.Ordinal));
        var buffer=new byte[32768];
        for(int n=0;n<buffer.Length;){
            int got=await tls.ReadAsync(buffer.AsMemory(n),ct);
            if(got==0)break;
            n+=got;
            if(buffer.AsSpan(0,n).IndexOf("<title>Example Domain</title>"u8)>=0)return;
        }
        throw new InvalidDataException();
    }
}
internal sealed class EntryOccupied():Exception("固定端口被占用，本次没有连接。请确认旧入口已退出，或到设置更换端口并更新应用里的代理地址。");
internal sealed partial class EntryGate
{
    readonly TcpListener listener;
    readonly SwitchCore core;
    readonly CancellationTokenSource stop=new();
    readonly HashSet<Task> clients=[];
    readonly Task loop;
    readonly int destination;
    internal readonly string Password;
    internal string Basic=>SwitchCore.Basic("v2:"+Password);
    internal readonly int Port;
    internal string Address=>"http://127.0.0.1:"+Port;
    internal readonly Meter Meter=new();
    internal volatile PathWindow OrdinaryWindow=new(),PrivateWindow=new();
    internal readonly Coexistence Coexist;
    internal volatile int General=-1,Ai=-1;
    internal volatile bool AiOpen;
    internal volatile Block[] Blocks=[];
    internal string Target=>core.Routing?.Ports!=null?ExplicitPolicy.Ordinary+":443":destination>0?"127.0.0.1:"+destination:"example.com:443";
    internal string LastStep="";
    internal volatile bool Open;
    internal volatile EdgeWindow? Edge;
    internal volatile SessionEntry? Applications;
    internal CurlAccess? Curl;
    internal void CancelCurl()=>Interlocked.Exchange(ref Curl,null)?.Stop();
    int checkPeer;
    internal static TcpListener Reserve(int port){
        try{return Listener(port);}
        catch(SocketException e)when(port>0&&e.SocketErrorCode is SocketError.AddressAlreadyInUse or SocketError.AccessDenied){throw new EntryOccupied();}
        catch(SocketException){throw new LineFailure("本次入口无法监听，请检查设置中的端口。");}
    }
    internal EntryGate(TcpListener reserved,SwitchCore kernel,int testPort,Action changed,bool lab,string? appKey){
        core=kernel;destination=testPort;
        Password=appKey??SwitchCore.RandomHex();
        Blocks=kernel.Routing?.Blocks??[];
        listener=reserved;
        Port=Number(listener);
        Coexist=new(lab||testPort!=0,changed);
        loop=Task.Run(Accept);
    }
    // Ordinary authenticated client. It never reserves checkPeer or selects a kernel identity.
    internal async Task<TcpClient> OpenDownload(SwitchCore owner,int expected,CancellationToken ct){
        var route=core.Routing!;
        var blocks=Blocks;
        string host=route.Policy.Test?ExplicitPolicy.Download:Comparison.Host;
        bool Ready()=>core==owner&&Open&&General==expected&&expected>=0&&Blocks==blocks&&
            !route.Dedicated.Contains(expected)&&route.Policy.Decide(host,blocks,route.Dedicated.Length>0).Action=="general";
        var client=await Connect(Port,Environment.ProcessId,Ready,ct);
        try{
            Require(((IPEndPoint)client.Client.LocalEndPoint!).Port!=Volatile.Read(ref checkPeer));
            await ClientWire.Establish(client,host+":443",Basic,ct);
            Require(Ready());
            return client;
        }catch{client.Dispose();throw;}
    }
    internal async Task<TcpClient> Probe(CancellationToken ct,string? name=null){
        var c=new TcpClient(AddressFamily.InterNetwork);
        try{
            c.Client.Bind(new IPEndPoint(IPAddress.Loopback,0));
            int peer=((IPEndPoint)c.Client.LocalEndPoint!).Port;
            Interlocked.Exchange(ref checkPeer,peer);
            Require(Owner(Port)==Environment.ProcessId);
            await c.ConnectAsync(IPAddress.Loopback,Port,ct);
            Require(Owner(Port,peer)==Environment.ProcessId);
            await ClientWire.Establish(c,name==null?Target:name+":443",Basic,ct);
            return c;
        }catch{c.Dispose();throw;}
        finally{Interlocked.Exchange(ref checkPeer,0);}
    }
    async Task Accept(){
        // Refresh on the existing lifetime only. A slow process query cannot
        // delay accepting, dialing, forwarding or cancelling an application.
        async Task SampleOnce(bool first){
            if(!first)await Task.Delay(Coexistence.IntervalMs,stop.Token);
            stop.Token.ThrowIfCancellationRequested();
            Coexist.Refresh(Port,Meter,Standard?.Local);
        }
        var sample=Task.Run(()=>SampleOnce(true));
        try{
            while(!stop.IsCancellationRequested){
                var pending=listener.AcceptTcpClientAsync(stop.Token).AsTask();
                while(!pending.IsCompleted&&!stop.IsCancellationRequested&&
                      await Task.WhenAny(pending,sample)==sample){
                    if(!stop.IsCancellationRequested)sample=SampleOnce(false);
                }
                if(sample.IsCompleted&&!stop.IsCancellationRequested)sample=SampleOnce(false);
                var incoming=await pending;
                if(stop.IsCancellationRequested){incoming.Dispose();break;}
                lock(clients){
                    if(clients.Count>=96){incoming.Dispose();continue;}
                    var task=Serve(incoming,stop.Token);
                    clients.Add(task);
                    _=task.ContinueWith(t=>{lock(clients)clients.Remove(t);},TaskScheduler.Default);
                }
            }
        }catch(Exception) when(stop.IsCancellationRequested){}
        finally{
            try{await sample;}catch(OperationCanceledException) when(stop.IsCancellationRequested){}
            Coexist.Clear();
        }
    }
    internal static bool Allowed(string authority){
        var host=Host.Parse(authority);
        return host.Kind==HostKind.Domain && host.Name.Contains('.') && host.Port==443 &&
            authority.Equals(host.Name+":443",StringComparison.OrdinalIgnoreCase) &&
            !Policy.Protected.Any(d=>host.Name==d||host.Name.EndsWith("."+d,StringComparison.Ordinal)) &&
            !host.Name.EndsWith(".local",StringComparison.Ordinal) && !host.Name.EndsWith(".localhost",StringComparison.Ordinal);
    }
    async Task Serve(TcpClient client,CancellationToken ct){
        int flowId=0;PathWindow.Exchange? exchange=null;
        using(client)try{
            client.NoDelay=true;
            var app=client.GetStream();
            using var timeout=CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(12000);
            var budget=timeout.Token;
            var first=new byte[1];
            if(await client.Client.ReceiveAsync(first.AsMemory(),SocketFlags.Peek,budget)!=1)return;
            if(first[0]==22){
                int sender=((IPEndPoint)client.Client.RemoteEndPoint!).Port;
                var secure=Edge is {} edge&&edge.Reserved(sender)?edge.Grant:Standard;
                if(secure?.Identity is {} identity)
                    await SecureProxy(client,sender,secure,identity,ct,budget);
                return;
            }
            var rows=(await Read(app,budget,true)).Split("\r\n");
            var req=rows[0].Split(' ');
            var auth=rows.Where(s=>s.StartsWith("Proxy-Authorization:",StringComparison.OrdinalIgnoreCase)).ToArray();
            int peer=((IPEndPoint)client.Client.RemoteEndPoint!).Port;
            var ticket=Volatile.Read(ref Curl);
            bool Auth(string basic)=>auth.Length==1&&CryptographicOperations.FixedTimeEquals(
                Encoding.ASCII.GetBytes(auth[0][20..].Trim()),Encoding.ASCII.GetBytes("Basic "+basic));
            // A separate, opt-in credential is never treated as ordinary or as a probe.
            if(Standard is {Identity:null} grant&&Auth(grant.Basic)&&grant.Bind(peer,Port)){
                await ServeStandard(grant,rows,req,app,peer,ct,budget);
                return;
            }
            bool batch=ticket!=null&&Auth(ticket.Basic)&&ticket.Owns(peer,Port);
            LastStep="auth";if(!batch&&!Auth(Basic)){
                Meter.Error("auth");await Send(app,"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"DshProxy\"\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",budget);return;
            }
            LastStep="target";
            string authority=req.Length==3?req[1]:"";
            var h=Host.Parse(authority);
            var route=core.Routing;
            bool ai=route?.Policy.IsPrivate(h.Name??"")==true;
            var snapshot=Blocks;
            int expectedPort=batch&&route?.Ports!=null?ticket!.TargetPort:443;
            bool valid=route==null?(destination>0?authority==Target:Allowed(authority)):
                h.Kind==HostKind.Domain&&h.Name!=null&&h.Port==expectedPort&&authority.Equals(h.Name+":"+expectedPort,StringComparison.OrdinalIgnoreCase)
                &&(route.Ports==null||route.Ports.ContainsKey(route.FixtureName(h.Name)))&&h.Name!="probe.invalid"
                &&route.Policy.Decide(h.Name,snapshot,route.Dedicated.Length>0).Action!="reject";
            if(batch)valid&=ticket==Volatile.Read(ref Curl)&&ticket!.Allows(h.Name,ai);
            if(!valid||!ExplicitRequest.Valid(rows)){
                Meter.Error("policy");
                await Send(app,"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",budget);return;
            }
            var checking=!batch&&peer==Volatile.Read(ref checkPeer)&&Owner(peer,Port)==Environment.ProcessId;
            int node=ai?Ai:General;
            var window=ai?PrivateWindow:OrdinaryWindow;
            LastStep="peer";if(!(ai?AiOpen:Open) && !checking){
                Meter.Error("group_unavailable");
                await Send(app,"HTTP/1.1 503 Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",budget);return;
            }
            LastStep="upstream";using var upstream=await core.Dial(route==null?authority:route.Map(h.Name!),budget);
            if(batch&&ticket!=Volatile.Read(ref Curl))return;
            if(!checking&&(!(ai?AiOpen:Open)||node!=(ai?Ai:General)||Blocks!=snapshot))return;
            if(!checking)exchange=new(window);
            flowId=Meter.Begin(node,ai,checking,peer);
            await Send(app,"HTTP/1.1 200 Connection established\r\n\r\n",budget);
            LastStep="copy";var remote=upstream.GetStream();
            using var flow=CancellationTokenSource.CreateLinkedTokenSource(ct);
            var up=Meter.Pump(app,remote,true,flow.Token,exchange);
            var down=Meter.Pump(remote,app,false,flow.Token,exchange);
            await Task.WhenAny(up,down);flow.Cancel();
            await Task.WhenAll(up,down);
        }catch(Exception e)when(e is IOException or SocketException or OperationCanceledException or UnauthorizedAccessException or
            ObjectDisposedException or InvalidDataException or InvalidOperationException or IndexOutOfRangeException or ArgumentException){if(flowId==0&&!ct.IsCancellationRequested)Meter.Error("handshake");}
        finally{exchange?.End();if(flowId!=0)Meter.End(flowId);}
    }
    internal async Task Stop(){
        CancelCurl();Open=AiOpen=false;stop.Cancel();listener.Stop();
        if(Applications is {} apps)await apps.DisposeAsync();
        await loop.ConfigureAwait(false);
        Task[] live;lock(clients)live=clients.ToArray();
        await Task.WhenAll(live).ConfigureAwait(false);stop.Dispose();
    }
}
