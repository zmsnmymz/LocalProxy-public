using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using DshProxy.Core;
using static DshProxy.Desktop.Proxy.Wire;

namespace DshProxy.Desktop.Proxy;

// Test-only network. Both ends are real Mihomo processes. Only a held TCP target on loopback can be reached.
internal sealed class LoopStation:IDisposable
{
    readonly TcpListener origin=Listener();
    readonly CancellationTokenSource stop=new();
    readonly Dictionary<int,int> senders=[];
    readonly List<OwnedCore> servers=[];
    readonly byte[] key=RandomNumberGenerator.GetBytes(32);
    readonly ConcurrentDictionary<string,int> received=new();
    readonly Dictionary<string,TcpListener> extra=[];
    internal Dictionary<string,int>? Ports{get;private set;}
    internal int CountFor(int i)=>received.Values.Count(x=>x==i);
    internal void Multi(){
        Require(Lines.Count==0);
        Ports=new(){{ExplicitPolicy.Ordinary,Number(origin)}};
        foreach(var name in ExplicitPolicy.FixtureHosts.Skip(1)){
            extra[name]=Listener();Ports.Add(name,Number(extra[name]));
        }
    }
    internal int Port=>Number(origin);
    internal List<Upstream> Lines{get;}=[];
    internal int Hits=>received.Count;
    int downloadHits;
    internal int DownloadHits=>Volatile.Read(ref downloadHits);
    internal enum Shape { Normal,Slow,Drip,Stall,Short,Chunked,Ambiguous,Redirect,NoHeaders }
    internal volatile Shape Response;
    internal volatile bool DropProbe;
    // Optional synthetic HTTPS destination on the existing loopback listeners.
    internal volatile AppOrigin? Application;
    internal TaskCompletionSource? BodyStarted;
    async Task ReplySample(Stream s,string proof,int bytes,CancellationToken ct){
        var shape=Response;
        if(shape==Shape.NoHeaders){await Task.Delay(9000,ct);return;}
        bool chunked=shape is Shape.Chunked or Shape.Ambiguous;
        string framing=(shape==Shape.Chunked?"":$"Content-Length: {bytes}\r\n")+(chunked?"Transfer-Encoding: chunked\r\n":"");
        string status=shape==Shape.Redirect?"302 Found\r\nLocation: https://reject.invalid/":"200 OK";
        await Send(s,$"HTTP/1.1 {status}\r\n{framing}Proof: {proof}\r\n\r\n",ct);
        if(shape is Shape.Redirect or Shape.Ambiguous)return;
        if(chunked)await Send(s,$"{bytes:x}\r\n",ct);
        int count=shape switch{Shape.Short=>Math.Min(4_296_366,bytes/2),Shape.Stall=>130000,_=>bytes};
        int delay=shape switch{Shape.Slow=>60,Shape.Drip=>800,_=>0};
        await SyntheticBody.WriteAsync(s,count,shape==Shape.Drip?32000:65536,delay,ct);
        if(chunked)await Send(s,"\r\n0\r\n\r\n",ct);
        if(shape==Shape.Stall)await Task.Delay(9500,ct);
    }
    internal string Last="—";
    internal bool Clean=>servers.All(x=>x.Clean);
    internal int Pid(int i)=>servers[i].Pid;
    internal void Fail(int i)=>servers[i].ForceExitForTest();
    internal readonly List<int> Udp=[];
    internal List<string> Pins {get;}=[];
    internal async Task Add(string label,string error,CancellationToken ct,bool v6=false,bool rotate=false){
        PersonalNode? original=null;
        if(rotate){
            Require(servers.Count==1&&Lines[0].V6==v6);
            original=Lines[0].Node;
            servers[0].Dispose();Require(servers[0].Clean);
            servers.Clear();Lines.Clear();senders.Clear();Udp.Clear();Pins.Clear();
        }
        using var sock=new UdpClient(new IPEndPoint(v6?IPAddress.IPv6Loopback:IPAddress.Loopback,original?.Port??0));
        int port=((IPEndPoint)sock.Client.LocalEndPoint!).Port;
        Require(port>=20000 && !Udp.Contains(port));Udp.Add(port);
        string host="line"+Lines.Count+".gateway.net";
        var now=DateTimeOffset.UtcNow;
        using var rootKey=ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var rootReq=new CertificateRequest("CN=Isolated test "+Guid.NewGuid().ToString("N"),rootKey,HashAlgorithmName.SHA256);
        rootReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true,false,0,true));
        rootReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign,true));
        using var ca=rootReq.CreateSelfSigned(now.AddDays(-6),now.AddDays(2));
        using var k=ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var req=new CertificateRequest("CN="+host,k,HashAlgorithmName.SHA256);
        var san=new SubjectAlternativeNameBuilder();san.AddDnsName(host);
        req.CertificateExtensions.Add(san.Build());
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection{new Oid("1.3.6.1.5.5.7.3.1")},true));
        using var leaf=req.Create(ca,now.AddDays(-4),error=="expired"?now.AddDays(-2):now.AddDays(1),RandomNumberGenerator.GetBytes(16));
        string password=SwitchCore.RandomHex(),obfs=label is "B" or "G2"?SwitchCore.RandomHex():"";
        Pins.Add(leaf.GetCertHashString(HashAlgorithmName.SHA256));
        if(original!=null){password=original.Auth;obfs=original.Obfs;}
        var config=OwnedCore.Base();
        var listener=new Dictionary<string,object>{
            ["name"]="private",["type"]="hysteria2",["listen"]=v6?"::1":"127.0.0.1",["port"]=port,["users"]=new{demo=password},
            ["certificate"]=leaf.ExportCertificatePem(),["private-key"]=k.ExportPkcs8PrivateKeyPem()
        };
        if(obfs.Length>0){listener["obfs"]="salamander";listener["obfs-password"]=obfs;}
        if(error=="missing"){listener.Remove("certificate");listener.Remove("private-key");}
        config["listeners"]=new[]{listener};
        config["rules"]=(Ports?.Values.AsEnumerable()??new[]{Port}).Select(p=>$"AND,((NETWORK,TCP),(IP-CIDR,127.0.0.1/32,no-resolve),(DST-PORT,{p})),DIRECT").Append("MATCH,REJECT").ToArray();
        var server=new OwnedCore();servers.Add(server);
        sock.Dispose();
        await server.Run(config,pid=>(v6?Udp6Owner(port):UdpOwner(port,true))==pid,ct);
        senders.Add(server.Pid,Lines.Count);
        var n=PersonalNode.Create("本机线路 "+label,host,port.ToString(),error=="password"?"wrong":password,
            error=="name"?"other.gateway.net":host,obfs);
        Lines.Add(new(){Label=label,Node=n,TestPort=port,V6=v6,Trust=error=="trust"?null:ca.ExportCertificatePem()});
    }
    internal void Begin(){
        foreach(var listener in extra.Values.Append(origin))_=Task.Run(()=>Accept(listener));
    }
    async Task Accept(TcpListener listener){
        try{
            while(!stop.IsCancellationRequested){
                var c=await listener.AcceptTcpClientAsync(stop.Token);
                _=Serve(c);
            }
        }catch when(stop.IsCancellationRequested){}
    }
    async Task Serve(TcpClient peer){
        using(peer)try{
            int port=((IPEndPoint)peer.Client.RemoteEndPoint!).Port;
            var s=peer.GetStream();
            if(Application is {} originServer){
                var head=new byte[1];
                if(await peer.Client.ReceiveAsync(head,SocketFlags.Peek,stop.Token)==1&&head[0]==22){
                    int local=((IPEndPoint)peer.Client.LocalEndPoint!).Port;
                    int sender=Owner(port,local);
                    if(senders.TryGetValue(sender,out int source)&&servers[source].Same()){
                        var name=Ports!.Single(p=>p.Value==local).Key;
                        await originServer.Reply(peer,Lines[source].Label,name);
                    }
                    return;
                }
            }
            while(!stop.IsCancellationRequested){
                var q=await Read(s,stop.Token);
                bool sample=q.Length==43&&q.EndsWith(":sample",StringComparison.Ordinal);
                bool large=q.Length==42&&q.EndsWith(":large",StringComparison.Ordinal);
                if(DropProbe&&Ports!=null&&((IPEndPoint)peer.Client.LocalEndPoint!).Port==Ports["probe.invalid"])return;
                if(sample||large){
                    if(Ports!=null&&((IPEndPoint)peer.Client.LocalEndPoint!).Port==Ports[ExplicitPolicy.Download])
                        Interlocked.Increment(ref downloadHits);
                    q=q[..36];
                }
                int id=Owner(port,((IPEndPoint)peer.Client.LocalEndPoint!).Port);
                if(!senders.TryGetValue(id,out var idx)||!servers[idx].Same()||q.Length!=36||!received.TryAdd(q,idx))return;
                if(sample||large){
                    await ReplySample(s,Signature(q,idx),large?DownloadBudget.Large:DownloadBudget.Small,stop.Token);return;
                }
                await Send(s,Signature(q,idx)+"\n",stop.Token);
            }
        }catch(Exception e)when(e is IOException or SocketException or ObjectDisposedException or OperationCanceledException or InvalidDataException){}
    }
    internal bool CheckSample(string q,string answer,int idx)=>received.TryGetValue(q,out var actual)&&actual==idx&&Signature(q,idx)==answer;
    string Signature(string q,int idx)=>Convert.ToHexString(HMACSHA256.HashData(key,Encoding.ASCII.GetBytes(q+"/"+idx)));
    string Confirm(string q,string answer,int idx){
        Require(received.TryGetValue(q,out var real)&&idx==real&&answer==Signature(q,idx));
        return Last=Lines[idx].Label+" / "+answer[..12];
    }
    internal async Task<string> Exchange(TcpClient c,int idx,CancellationToken ct,bool lose=false){
        var nonce=SwitchCore.RandomHex();
        var s=c.GetStream();
        await Send(s,nonce+"\n",ct);
        if(lose){
            for(int j=0;j<80 && !received.ContainsKey(nonce);j++)await Task.Delay(15,ct);
            Require(received.TryGetValue(nonce,out int actual)&&actual==idx);
            throw new IOException("receipt discarded");
        }
        return Confirm(nonce,await Read(s,ct),idx);
    }
    internal async Task<string> Verify(EntryGate gate,int idx,CancellationToken ct,bool lose=false){
        using var c=await gate.Probe(ct);
        return await Exchange(c,idx,ct,lose);
    }
    internal async Task<string> Separate(EntryGate gate,int idx,CancellationToken ct,string? host=null){
        var nonce=SwitchCore.RandomHex();
        var psi=new ProcessStartInfo(Path.Combine(AppContext.BaseDirectory,"DshProxy.exe"),"--v05-client"){
            UseShellExecute=false,CreateNoWindow=true,RedirectStandardInput=true,RedirectStandardOutput=true
        };
        using var p=Process.Start(psi)!;
        try{
            await p.StandardInput.WriteLineAsync($"{Environment.ProcessId} {gate.Port} {Port} {gate.Basic} {nonce} {host??(Ports==null?"legacy":ExplicitPolicy.Ordinary)}");
            p.StandardInput.Close();
            var response=await p.StandardOutput.ReadLineAsync(ct);
            await p.WaitForExitAsync(ct);
            Require(p.ExitCode==0);
            return Confirm(nonce,response??"",idx);
        }finally{if(!p.HasExited){p.Kill();p.WaitForExit();}}
    }
    internal static async Task<int> Child(){
        try{
            using var timeout=new CancellationTokenSource(7500);
            var ct=timeout.Token;
            var words=(await Console.In.ReadLineAsync(ct))!.Split(' ');
            int pid=int.Parse(words[0]),proxy=int.Parse(words[1]),target=int.Parse(words[2]);
            using var parent=Process.GetProcessById(pid);
            bool Same()=>!parent.HasExited && parent.MainModule!.FileName==Environment.ProcessPath && Owner(target)==pid;
            Require(words.Length==6 && Same() && words[4].Length==36 && words[4].All(char.IsAsciiHexDigit));
            using var c=await Connect(proxy,pid,Same,ct);
            Require(words[5]=="legacy"||ExplicitPolicy.FixtureHosts.Contains(words[5]));
            await ClientWire.Establish(c,words[5]=="legacy"?"127.0.0.1:"+target:words[5]+":443",words[3],ct);
            await Send(c.GetStream(),words[4]+"\n",ct);
            Console.WriteLine(await Read(c.GetStream(),ct));return 0;
        }catch{return 2;}
    }
    internal string Trace=>servers[0].Log;
    public void Dispose(){
        if(stop.IsCancellationRequested)return;
        stop.Cancel();origin.Stop();foreach(var l in extra.Values)l.Stop();foreach(var job in servers)job.Dispose();stop.Dispose();
    }
}
