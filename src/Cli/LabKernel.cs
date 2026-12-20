using System.Diagnostics;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using static DshProxy.Cli.Wire;

namespace DshProxy.Cli;

internal sealed class LabKernel:IDisposable
{
    readonly string exe,dir;
    readonly LabJob job=new();
    readonly string token=Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
    readonly string auth="test:"+Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
    readonly int control,mixed;
    Process? child;
    long born;
    bool stopped;
    public int Pid=>child!.Id;
    public LabKernel(string folder,string file){
        exe=file;dir=folder;
        using var x=Listener();using var y=Listener();
        control=Number(x);mixed=Number(y);
    }
    public bool Same()=>!stopped && child is { HasExited:false } &&
        child.StartTime.ToUniversalTime().Ticks==born && string.Equals(child.MainModule?.FileName,exe,StringComparison.OrdinalIgnoreCase);
    string RuleFile => Path.Combine(dir,"game.txt");
    bool fixture;
    static byte[] Rules(bool on)=>Encoding.ASCII.GetBytes(on?"DOMAIN,probe.invalid\nIP-CIDR,127.0.0.1/32,no-resolve\n":"DOMAIN,empty.invalid\n");
    void PrepareRules(bool on){
        string tmp=RuleFile+".part";
        using(var f=new FileStream(tmp,FileMode.CreateNew,FileAccess.Write,FileShare.None))
            f.Write(Rules(on));
        File.Move(tmp,RuleFile,true);
    }
    public async Task ApplyFixture(bool on,CancellationToken ct){
        Require(fixture && Same() && Owner(control)==Pid && Owner(mixed)==Pid);
        PrepareRules(on);
        using var locked=File.OpenRead(RuleFile);
        var expected=Rules(on);
        Require(locked.Length==expected.Length && new BinaryReader(locked).ReadBytes(expected.Length).SequenceEqual(expected));
        Require(await Request("fixture",2,ct)==204);
    }
    public int UdpPort(){
        Allow(mixed,mixed,()=>Same() && DatagramProbe.UdpOwner(mixed,true)==Pid);
        return mixed;
    }
    public async Task Start(int a,int b,CancellationToken ct,DatagramProbe? udp=null,StaticUdpRoute? via=null){
        Require(a!=b && a>=20000 && b>=20000);
        string cfg=Path.Combine(dir,"lab.yaml");
        int udpTarget=udp?.TargetPort??0;
        Require((udp==null && via==null) || (via!=null && Owner(via.Port)==Environment.ProcessId &&
            udpTarget>=20000 && DatagramProbe.UdpOwner(udpTarget,true)==Environment.ProcessId));
        string extra="",route="";
        if(udpTarget!=0){
            fixture=true;
            PrepareRules(false);
            route=$"  - {{name: StaticUDP, type: socks5, server: 127.0.0.1, port: {via!.Port}, udp: true}}";
            extra=$"""
            rule-providers:
              game:
                type: file
                behavior: classical
                format: text
                path: ./game.txt
            rules:
              - AND,((NETWORK,TCP),(DOMAIN,probe.invalid),(DST-PORT,443),(RULE-SET,game,no-resolve)),HopB
              - AND,((NETWORK,UDP),(IP-CIDR,127.0.0.1/32,no-resolve),(DST-PORT,{udpTarget}),(RULE-SET,game,no-resolve)),DIRECT
              - AND,((NETWORK,UDP),(IP-CIDR,127.0.0.1/32,no-resolve),(DST-PORT,{udpTarget})),StaticUDP
            """;
        }
        var yaml=$"""
        mixed-port: {mixed}
        bind-address: '127.0.0.1'
        allow-lan: false
        authentication: ['{auth}']
        skip-auth-prefixes: []
        external-controller: '127.0.0.1:{control}'
        secret: '{token}'
        mode: rule
        ipv6: false
        find-process-mode: off
        geo-auto-update: false
        log-level: silent
        tun:
          enable: false
        dns:
          enable: false
        profile:
          store-selected: false
          store-fake-ip: false
        proxies:
          - name: HopA
            type: http
            server: 127.0.0.1
            port: {a}
          - name: HopB
            type: http
            server: 127.0.0.1
            port: {b}
        {route}
        proxy-groups:
          - name: LAB
            type: select
            proxies: [HopA, HopB]
        {(udpTarget==0?"rules:":extra)}
          - AND,((DOMAIN,probe.invalid),(DST-PORT,443),(NETWORK,TCP)),LAB
          - MATCH,REJECT
        """;
        using(var write=new FileStream(cfg,FileMode.CreateNew,FileAccess.Write,FileShare.None))
            write.Write(Encoding.UTF8.GetBytes(yaml));
        using(var config=File.OpenRead(cfg)){
            Require(Encoding.UTF8.GetString(new BinaryReader(config).ReadBytes(8192))==yaml);
            using(var check=job.Start(exe,dir,true)){
                await check.WaitForExitAsync(ct).WaitAsync(TimeSpan.FromSeconds(6),ct);
                Require(check.ExitCode==0);
            }
            child=job.Start(exe,dir,false);
            born=child.StartTime.ToUniversalTime().Ticks;
            for(int i=0;i<100 && !child.HasExited;i++){
                if(Owner(control)==Pid && Owner(mixed)==Pid && Same())break;
                await Task.Delay(50,ct);
            }
            Require(Same() && Owner(control)==Pid && Owner(mixed)==Pid);
        }
        File.Delete(cfg);
    }
    // Token and URL are private. Every request uses a fresh, verified, server-owned connection.
    async Task<int> Request(string? select,int credentials,CancellationToken ct,bool dropReply=false){
        if(select is not (null or "A" or "B" or "fixture"))throw new ArgumentOutOfRangeException(nameof(select));
        if(!Same())throw new UnauthorizedAccessException();
        using var c=await Connect(control,Pid,Same,ct);
        string body=select is null or "fixture"?"":"{\"name\":\"Hop"+select+"\"}";
        string method=select=="fixture"?"PUT /providers/rules/game":select==null?"GET /version":"PUT /proxies/LAB";
        string key=credentials==0?"":"Authorization: Bearer "+(credentials==1?"wrong":token)+"\r\n";
        var stream=c.GetStream();
        Allow(control,control,Same);
        await Send(stream,$"{method} HTTP/1.1\r\nHost: 127.0.0.1:{control}\r\n{key}Content-Type: application/json\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n{body}",ct);
        if(dropReply){
            // Cut the read side before decoding any control response. A completed send is not a commit.
            c.Client.Shutdown(SocketShutdown.Send);
            return 0;
        }
        var response=await Read(stream,ct,true);
        Require(Same());
        return int.Parse(response.Split(' ')[1],System.Globalization.CultureInfo.InvariantCulture);
    }
    public async Task CheckAuth(CancellationToken ct){
        Require(await Request(null,0,ct)==401 && await Request("B",1,ct)==401 && await Request(null,2,ct)==200);
    }
    public async Task DropControlReceipt(string line,CancellationToken ct)=>Require(await Request(line,2,ct,true)==0);
    public async Task Select(string line,CancellationToken ct)=>Require(await Request(line,2,ct)==204);
    public async Task<TcpClient> Open(bool validTarget,CancellationToken ct){
        var c=await Connect(mixed,Pid,Same,ct);
        try{
            string name=validTarget?"probe.invalid":"denied.invalid";
            string cred=Convert.ToBase64String(Encoding.ASCII.GetBytes(auth));
            await Send(c.GetStream(),$"CONNECT {name}:443 HTTP/1.1\r\nHost: {name}:443\r\nProxy-Authorization: Basic {cred}\r\n\r\n",ct);
            Require((await Read(c.GetStream(),ct,true)).StartsWith("HTTP/1.1 200 ",StringComparison.Ordinal));
            return c;
        }catch{c.Dispose();throw;}
    }
    public void Dispose(){
        if(stopped)return;
        stopped=true;
        job.Dispose();
        if(child!=null){
            using(child)Require(child.WaitForExit(5000));
            Require(Owner(control)==0 && Owner(mixed)==0 && DatagramProbe.UdpOwner(mixed)==0);
        }
    }
}
