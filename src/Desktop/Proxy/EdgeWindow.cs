using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using DshProxy.Core;
using static DshProxy.Desktop.Proxy.Wire;

namespace DshProxy.Desktop.Proxy;

// Only this window's job can use this extra loopback port. The browser never
// receives a proxy password. Each accepted tunnel uses a second, mutually
// checked loopback connection to the existing authenticated HTTPS entry.
internal sealed class EdgeWindow
{
    readonly EntryGate gate;
    readonly EdgeProcess? browser;
    readonly TcpListener listener;
    readonly CancellationTokenSource stop=new();
    readonly ConcurrentDictionary<int,byte> pending=new();
    readonly HashSet<Task> clients=[];
    readonly int sequence;
    readonly Action<EdgeWindow> changed;
    readonly SynchronizationContext ui;
    internal readonly StandardGrant Grant;
    internal readonly EdgeCounter Relay=new(),General=new(),Dedicated=new();
    internal readonly int Port;
    Task? loop,closing;
    volatile Process? testClient;
    int generations,unauthorized,invalid,errors,home,authorized,active;
    bool? gone,removed;
    internal volatile string State="starting";
    internal string? Issue;
    internal EdgeStartFailure? Failure;
    internal bool Attached=>!stop.IsCancellationRequested&&gate.Edge==this;
    internal EdgeWindow(EntryGate gate,int sequence,Action<EdgeWindow> changed,AppOrigin? lab){
        this.gate=gate;this.sequence=sequence;this.changed=changed;
        ui=SynchronizationContext.Current??throw new InvalidOperationException();
        listener=Listener();Port=Number(listener);
        try{
            Grant=new(gate,false,lab,true);
            if(lab==null)browser=new();
        }catch{listener.Stop();Grant?.Filter(null);throw;}
    }
    internal void Start(){
        Require(Attached);
        browser?.Start(Port,RootExited);
        loop=Task.Run(Accept);
    }
    void RootExited(bool failed)=>ui.Post(_=>{if(Attached)_=Close(failed?"process_exit":null);},null);
    internal void ObserveFixtureExit(Process owned){
        Require(Grant.Lab!=null&&browser==null&&Attached&&owned.Id!=Environment.ProcessId);
        EdgeProcess.OnExit(owned,RootExited);
    }
    // The test route can only target AppOrigin and a verified synthetic kernel.
    internal void AttachFixture(Process p){
        Require(Grant.Lab!=null&&browser==null&&Attached&&p.Id!=Environment.ProcessId&&
            (testClient==null||testClient.HasExited));
        fixturePid=0;testClient=p;
    }
    internal void ReleaseFixture(Process p){
        Require(Grant.Lab!=null&&browser==null&&p.HasExited&&testClient==p);
        testClient=null;
    }
    internal bool Reserved(int peer)=>Attached&&pending.ContainsKey(peer)&&Owner(peer,gate.Port)==Environment.ProcessId;
    internal bool Claim(int peer)=>Reserved(peer)&&pending.TryRemove(peer,out _);
    bool Owns(int peer){
        int id=Owner(peer,Port);
        if(id<=0||id==Environment.ProcessId||!Attached)return false;
        bool fresh;
        if(browser!=null){
            if(!browser.Network(id,out fresh))return false;
        }else{
            if(Grant.Lab==null||testClient is not {HasExited:false} p||p.Id!=id)return false;
            fresh=id!=fixturePid;fixturePid=id;
        }
        if(fresh)Interlocked.Increment(ref generations);
        return Attached&&Owner(peer,Port)==id&&Owner(Port,peer)==Environment.ProcessId;
    }
    int fixturePid;
    async Task Accept(){
        try{
            while(!stop.IsCancellationRequested){
                var socket=await listener.AcceptTcpClientAsync(stop.Token);
                lock(clients){
                    if(!Attached||clients.Count>=96){socket.Dispose();Interlocked.Increment(ref invalid);continue;}
                    var task=Serve(socket);
                    clients.Add(task);
                    _=task.ContinueWith(t=>{lock(clients)clients.Remove(t);},TaskScheduler.Default);
                }
            }
        }catch when(stop.IsCancellationRequested){}
        catch{ui.Post(_=>{if(Attached)_=Close("listener");},null);}
    }
    const string Refuse="HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    async Task Serve(TcpClient socket){
        bool counted=false;
        using(socket)try{
            using var flow=CancellationTokenSource.CreateLinkedTokenSource(stop.Token);
            using var timeout=CancellationTokenSource.CreateLinkedTokenSource(flow.Token);
            timeout.CancelAfter(12000);
            var ct=timeout.Token;
            socket.NoDelay=true;
            int peer=((IPEndPoint)socket.Client.RemoteEndPoint!).Port;
            var app=socket.GetStream();
            bool admit;
            try{admit=Owns(peer);}catch{admit=false;}
            if(!admit){
                Interlocked.Increment(ref unauthorized);
                await Send(app,Refuse,ct);return;
            }
            var rows=(await Read(app,ct,true)).Split("\r\n");
            Require(Owns(peer));
            if(State=="starting"){
                ui.Post(_=>{if(Attached&&State=="starting"){State="ready";changed(this);}},null);
            }
            string local="127.0.0.1:"+Port;
            if(rows[0]=="GET http://"+local+"/ HTTP/1.1"||rows[0]=="GET / HTTP/1.1"){
                Require(rows.Count(s=>s.StartsWith("Host:",StringComparison.OrdinalIgnoreCase))==1&&
                    rows.Any(s=>s.Equals("Host: "+local,StringComparison.OrdinalIgnoreCase)));
                var page=Encoding.UTF8.GetBytes("<!doctype html><html lang=zh-CN><meta charset=utf-8><title>独立 Edge · DshProxy</title>"+
                    "<h1>这个窗口已接入 DshProxy</h1><p>在地址栏输入 HTTPS 网址。这里使用独立临时资料，断开代理会关闭这个窗口。</p>"+
                    "<p>这是本机起始页，还未验证外部网站。请先保存正在编辑的内容再断开。</p></html>");
                await Send(app,"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\n"+
                    "Content-Security-Policy: default-src 'none'; frame-ancestors 'none'\r\nContent-Length: "+page.Length+"\r\nConnection: close\r\n\r\n",ct);
                await app.WriteAsync(page,ct);Interlocked.Increment(ref home);return;
            }
            int port=Grant.Lab?.NativePort??443;
            if(!EdgeConnect.TryParse(rows,out var name,port)||Grant.Lab!=null&&SessionFixture.Kind(name)==""){
                Interlocked.Increment(ref invalid);await Send(app,Refuse,ct);return;
            }
            using var target=await Connect(gate.Port,Environment.ProcessId,()=>Attached&&Owns(peer),ct);
            int localPeer=((IPEndPoint)target.Client.LocalEndPoint!).Port;
            using var expected=X509CertificateLoader.LoadCertificate(Grant.Identity!.Certificate.RawData);
            using var tunnel=new SslStream(target.GetStream(),true,(_,certificate,_,errors)=>
                errors==SslPolicyErrors.None&&certificate!=null&&
                CryptographicOperations.FixedTimeEquals(certificate.GetRawCertData(),expected.RawData));
            Require(pending.TryAdd(localPeer,0));
            try{
                await tunnel.AuthenticateAsClientAsync(new SslClientAuthenticationOptions{
                    TargetHost="127.0.0.1",AllowRenegotiation=false,AllowTlsResume=false,
                    EnabledSslProtocols=SslProtocols.Tls12|SslProtocols.Tls13,
                    CertificateChainPolicy=new X509ChainPolicy{TrustMode=X509ChainTrustMode.CustomRootTrust,
                        CustomTrustStore={expected},DisableCertificateDownloads=true,RevocationMode=X509RevocationMode.NoCheck}
                },ct);
                Require(Attached&&Owns(peer)&&Owner(gate.Port,localPeer)==Environment.ProcessId&&Reserved(localPeer));
                var address=name+":"+port;
                await Send(tunnel,$"CONNECT {address} HTTP/1.1\r\nHost: {address}\r\nProxy-Authorization: Basic {Grant.Basic}\r\n\r\n",ct);
                var reply=await Read(tunnel,ct,true);
                if(!reply.StartsWith("HTTP/1.1 200 ",StringComparison.Ordinal)){
                    if(!reply.StartsWith("HTTP/1.1 403 ",StringComparison.Ordinal))Interlocked.Increment(ref errors);
                    await Send(app,Refuse,ct);return;
                }
            }finally{pending.TryRemove(localPeer,out _);}
            Require(Owns(peer));
            Interlocked.Increment(ref authorized);Interlocked.Increment(ref active);counted=true;
            await Send(app,"HTTP/1.1 200 Connection established\r\n\r\n",ct);
            var up=app.CopyToAsync(tunnel,32768,flow.Token);
            var down=tunnel.CopyToAsync(app,32768,flow.Token);
            await Task.WhenAny(up,down);flow.Cancel();
            try{await Task.WhenAll(up,down);}catch(OperationCanceledException)when(flow.IsCancellationRequested){}
        }catch(Exception e)when(e is IOException or SocketException or AuthenticationException or OperationCanceledException or
              UnauthorizedAccessException or CryptographicException or ArgumentException or InvalidOperationException or
              InvalidDataException or NotSupportedException or System.ComponentModel.Win32Exception){
            if(!counted&&Attached)Interlocked.Increment(ref errors);
        }finally{if(counted)Interlocked.Decrement(ref active);}
    }
    internal object Status()=>new{
        state=State,sessions=sequence,generation=sequence,networkGenerations=generations,active,
        rejected=unauthorized+invalid+Grant.Denied+Grant.RejectedHello,unauthorized,invalid,
        policyDenied=Grant.Denied,invalidHello=Grant.RejectedHello,errors,authorized,homeDelivered=home,
        relay=Relay.Snapshot(),general=General.Snapshot(),dedicated=Dedicated.Snapshot(),
        processGone=gone,profileRemoved=removed,issue=Issue,build=browser?.Build,
        launchIssue=Failure?.Reason,nativeError=Failure?.Native,fallback=false,applicationNative=false,
        scope=browser==null?"synthetic_curl":"owned_edge",replyBasis="target_tls_bytes",pageSuccess="unknown"
    };
    internal Task Close(string? problem=null)=>closing??=Finish(problem);
    async Task Finish(string? problem){
        Issue=problem;State="closing";
        stop.Cancel();
        Grant.Filter(null);
        // Retain the port until the browser job is gone. An exiting network
        // process cannot race to a new service that took the same port.
        try{
            if(browser!=null){
                gone=await browser.Close();removed=browser.Removed;
                if(gone!=true||removed!=true)Issue="cleanup_unconfirmed";
            }
        }catch{Issue="cleanup_unconfirmed";}
        finally{listener.Stop();}
        try{
            if(loop!=null)await loop;
            Task[] live;lock(clients)live=clients.ToArray();
            await Task.WhenAll(live).WaitAsync(TimeSpan.FromSeconds(4));
        }catch{Issue="drain_unconfirmed";}
        if(gate.Edge==this)gate.Edge=null;
        State=Issue==null?"closed":"failed";changed(this);
    }
}

internal sealed partial class Connection
{
    int edgeSessions;
    // Never keep the previous certificate, gate, node or process reachable for statistics.
    object? previousEdge;
    internal string? EdgeIssue {get;private set;}
    internal object EdgeStatus()=>Gateway?.Edge?.Status()??previousEdge??new{
        state=EdgeIssue==null?"off":"failed",sessions=edgeSessions,generation=edgeSessions,networkGenerations=0,active=0,rejected=0,authorized=0,homeDelivered=0,
        unauthorized=0,invalid=0,policyDenied=0,invalidHello=0,errors=0,processGone=(bool?)null,profileRemoved=(bool?)null,
        issue=EdgeIssue,build=(string?)null,launchIssue=EdgeIssue,nativeError=(int?)null,scope="off",
        relay=new EdgeCounter().Snapshot(),general=new EdgeCounter().Snapshot(),dedicated=new EdgeCounter().Snapshot(),
        fallback=false,applicationNative=false,replyBasis="target_tls_bytes",pageSuccess="unknown"};
    internal async Task<EdgeWindow> OpenEdge(bool fixture){
        var gate=Gateway??throw new InvalidOperationException();
        var origin=Station?.Application;
        Require(!Busy&&!Stopping&&gate.Edge==null&&(gate.Open||gate.AiOpen)&&Core?.Intact()==true&&
            Owner(gate.Port)==Environment.ProcessId&&Layout?.Policy.Test==fixture&&
            fixture==(Station!=null)&&fixture==(origin!=null));
        void OnChange(EdgeWindow e){
            if(e.State is "failed" or "closed"){
                previousEdge=e.Status();EdgeIssue=e.Issue;
            }
            Changed?.Invoke();
        }
        EdgeWindow window;
        try{window=new EdgeWindow(gate,edgeSessions+1,OnChange,origin);}
        catch{
            EdgeIssue="entry_setup";
            previousEdge=null;
            Changed?.Invoke();
            throw;
        }
        edgeSessions++;gate.Edge=window;EdgeIssue=null;previousEdge=null;
        try{window.Start();Changed?.Invoke();return window;}
        catch(Exception e){
            window.Failure=e as EdgeStartFailure??new EdgeStartFailure("process_setup");
            await window.Close(window.Failure.Reason);throw;
        }
    }
    internal Task CloseEdge()=>Gateway?.Edge?.Close()??Task.CompletedTask;
}
