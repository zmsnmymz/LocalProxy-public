using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using DshProxy.Core;
using static DshProxy.Desktop.Proxy.Wire;

namespace DshProxy.Desktop.Proxy;

internal sealed class LineFailure(string reason):Exception(reason);
internal static class EngineFile
{
    internal const string Pin="4316FF91FECEC2FCA9ACB5612D7400BA228C069FFD325B1F17F46F1D4EF7E0CD";
    internal static string Default=>Path.Combine(AppContext.BaseDirectory,"engine","mihomo.exe");
    internal static string Runs=>Path.Combine(AppContext.BaseDirectory,"private-v05");
    internal static string Local(string path){
        path=Path.GetFullPath(path);
        if(path.StartsWith(@"\\",StringComparison.Ordinal)||new DriveInfo(Path.GetPathRoot(path)!).DriveType!=DriveType.Fixed)
            throw new UnauthorizedAccessException();
        for(var here=path;here!=null;here=Path.GetDirectoryName(here))
            if(Path.Exists(here) && File.GetAttributes(here).HasFlag(FileAttributes.ReparsePoint))throw new UnauthorizedAccessException();
        return path;
    }
    internal static FileStream PinFile(string path){
        FileStream? stream=null;
        try{
            stream=File.OpenRead(Local(path));
            Require(stream.Length==47440384 && Convert.ToHexString(SHA256.HashData(stream))==Pin);
            stream.Position=0;
            return stream;
        }catch{stream?.Dispose();throw new LineFailure("找不到可信的内核，或文件已变化。请选择独立的 v1.19.29 x64 副本。");}
    }
    internal static void Install(string source){
        using var input=PinFile(source);
        var dest=Local(Default);
        if(source.Equals(dest,StringComparison.OrdinalIgnoreCase))return;
        Directory.CreateDirectory(Path.GetDirectoryName(dest)!);
        if(File.Exists(dest)){using var current=PinFile(dest);return;}
        string temp=dest+"."+Guid.NewGuid().ToString("N")+".part";
        try{
            using(var f=File.Open(temp,FileMode.CreateNew,FileAccess.Write,FileShare.None))input.CopyTo(f);
            using(var verify=PinFile(temp)){}
            File.Move(temp,dest,false);
        }finally{if(File.Exists(temp))File.Delete(temp);}
    }
    internal static bool Interrupted(){
        try{return Directory.Exists(Local(Runs)) && Directory.EnumerateDirectories(Runs,"run-*").Any();}
        catch{return true;}
    }
}
internal sealed class OwnedCore:IDisposable
{
    readonly string dir;
    readonly FileStream file;
    readonly KernelJob job;
    Process? process;
    long born;
    bool stopped;
    internal int Pid=>process!.Id;
    internal bool Clean{get;private set;}
    internal event Action? Lost;
    volatile bool unexpectedExit;
    internal bool ExitedUnexpectedly{
        get{try{return unexpectedExit||(!stopped&&process?.HasExited==true);}catch{return unexpectedExit;}}
    }
    internal static int Running;
    internal bool Same(){
        try{return !stopped && process is {HasExited:false} p && p.StartTime.ToUniversalTime().Ticks==born &&
            string.Equals(p.MainModule?.FileName,EngineFile.Default,StringComparison.OrdinalIgnoreCase);}
        catch{return false;}
    }
    internal OwnedCore(){
        file=EngineFile.PinFile(EngineFile.Default);
        try{
            dir=EngineFile.Local(Path.Combine(EngineFile.Runs,"run-"+Guid.NewGuid().ToString("N")));
            Directory.CreateDirectory(dir);
            job=new();
        }catch{file.Dispose();throw;}
    }
    internal static Dictionary<string,object> Base()=>new(){
        ["allow-lan"]=false,["bind-address"]="127.0.0.1",["mode"]="rule",["find-process-mode"]="off",
        ["geo-auto-update"]=false,["log-level"]="silent",["dns"]=new{enable=false},["tun"]=new{enable=false},
        ["profile"]=new Dictionary<string,bool>{{"store-selected",false},{"store-fake-ip",false}}
    };
    internal string Log=>job.FixtureLog;
    internal async Task Run(Dictionary<string,object> config,Func<int,bool> ready,CancellationToken ct){
        ct.ThrowIfCancellationRequested();
        bool test=config.ContainsKey("listeners")||config.ContainsKey("tls");
        if(test)config["log-level"]="debug";
        using(var abort=ct.Register(job.Dispose)){
            process=await Task.Run(()=>job.Launch(EngineFile.Default,dir,JsonSerializer.SerializeToUtf8Bytes(config),test),ct);
        }
        Interlocked.Increment(ref Running);
        born=process.StartTime.ToUniversalTime().Ticks;
        process.Exited+=(_,_)=>{if(!stopped){unexpectedExit=true;Lost?.Invoke();}};
        process.EnableRaisingEvents=true;
        for(int i=0;i<120 && !process.HasExited;i++){
            ct.ThrowIfCancellationRequested();
            if(Same() && ready(Pid))return;
            await Task.Delay(40,ct).ConfigureAwait(false);
        }
        throw new LineFailure("独立内核未能打开本机入口。请检查内核文件、目录或端口占用，再重试。");
    }
    internal void ForceExitForTest(){Require(Same());process!.Kill();}
    public void Dispose(){
        if(stopped)return;
        stopped=true;job.Dispose();
        try{
            if(process!=null && !process.WaitForExit(2500))return;
            EngineFile.Local(dir);
            foreach(var known in new[]{"cache.db","config.yaml"}){
                var path=Path.Combine(dir,known);
                if(File.Exists(path))File.Delete(EngineFile.Local(path));
            }
            Directory.Delete(dir,false);Clean=true;
        }catch{Clean=false;}
        finally{if(process!=null){Interlocked.Decrement(ref Running);process.Dispose();}file.Dispose();}
    }
}

internal sealed class Upstream
{
    internal required string Label{get;init;}
    internal required PersonalNode Node{get;init;}
    internal int TestPort{get;init;}
    internal bool V6{get;init;}
    internal string? Trust{get;init;}
    internal bool Synthetic=>TestPort!=0;
    internal Dictionary<string,object> Map(int index){
        var n=Node;
        var json=new Dictionary<string,object>{
            ["type"]="hysteria2",["name"]="Line"+index,["server"]=Synthetic?(V6?"::1":"127.0.0.1"):n.Server,
            ["port"]=Synthetic?TestPort:n.Port,["password"]=n.Auth,["sni"]=n.Sni,["skip-cert-verify"]=false,["udp"]=false
        };
        if(n.Fingerprint!=null)json["fingerprint"]=n.Fingerprint;
        var fields=n.Profile.Values();
        for(int j=0;j<fields.Length;j++)if(fields[j] is int value)
            json[TransportProfile.Fields[j]]=j<2?(object)value.ToString(System.Globalization.CultureInfo.InvariantCulture):value;
        if(n.Obfs.Length!=0){json["obfs"]="salamander";json["obfs-password"]=n.Obfs;}
        return json;
    }
}
internal sealed class SwitchCore:IDisposable
{
    internal readonly OwnedCore OwnerProcess=new();
    readonly string auth="bridge:"+RandomHex(),token=RandomHex();
    internal static string RandomHex()=>Convert.ToHexString(RandomNumberGenerator.GetBytes(18));
    internal static string Basic(string text)=>Convert.ToBase64String(Encoding.ASCII.GetBytes(text));
    internal int Control{get;private set;}
    internal int Tunnel{get;private set;}
    internal int Count{get;private set;}
    internal bool Clean=>OwnerProcess.Clean && Owner(Control)==0 && Owner(Tunnel)==0;
    internal Routing? Routing{get;private set;}
    readonly Dictionary<int,string> probeAuth=[];
    internal async Task VerifyAi(CancellationToken ct){
        Require(Routing is {Ports:null,Ai:>=0});
        using var tunnel=await Dial("example.com:443",ct,int.MaxValue);
        await ClientWire.CheckHttps(tunnel,ct);
    }
    internal static string[] NativeRules(ExplicitPolicy policy,bool dedicated,int[] normal){
        var rules=policy.Compile(dedicated,null,normal);
        if(dedicated)rules=rules.Prepend(
            "AND,((NETWORK,TCP),(DST-PORT,443),(DOMAIN,example.com),(IN-USER,aiCheck)),Dedicated").ToArray();
        return normal.Select(i=>
            $"AND,((NETWORK,TCP),(DST-PORT,443),(DOMAIN,{Comparison.Host}),(IN-USER,probe{i})),Line{i}").Concat(rules).ToArray();
    }
    internal bool Intact()=>OwnerProcess.Same()&&Owner(Control)==OwnerProcess.Pid&&Owner(Tunnel)==OwnerProcess.Pid;
    internal async Task Start(Upstream[] lines,int destination,CancellationToken ct,Routing? routing=null){
        Routing=routing;
        using(var a=Listener())using(var b=Listener()){Control=Number(a);Tunnel=Number(b);}
        Require(lines.Length is >0 and <=32 && lines.All(x=>x.Synthetic==(destination!=0)));
        Count=lines.Length;
        var cfg=OwnedCore.Base();
        cfg["port"]=Tunnel;
        cfg["authentication"]=new[]{auth};cfg["skip-auth-prefixes"]=Array.Empty<string>();
        cfg["external-controller"]="127.0.0.1:"+Control;cfg["secret"]=token;
        cfg["proxies"]=lines.Select((n,i)=>n.Map(i)).ToArray();
        cfg["proxy-groups"]=new[]{new{name="Choice",type="select",proxies=Enumerable.Range(0,Count).Select(i=>"Line"+i).ToArray()}};
        if(destination!=0){
            Require(destination>=20000 && Owner(destination)==Environment.ProcessId);
            cfg["ipv6"]=lines.Any(x=>x.V6);
            cfg["tls"]=new Dictionary<string,object>{{"custom-certifactes",lines.Select(x=>x.Trust).OfType<string>().Distinct().ToArray()}};
            cfg["rules"]=new[]{$"AND,((IP-CIDR,127.0.0.1/32,no-resolve),(DST-PORT,{destination}),(NETWORK,TCP)),Choice","MATCH,REJECT"};
        }else{
            cfg["ipv6"]=true;
            cfg["rules"]=Policy.Protected.Select(x=>"DOMAIN-SUFFIX,"+x+",REJECT").Concat(new[]{"NETWORK,TCP,Choice","MATCH,REJECT"}).ToArray();
        }
        if(routing!=null){
            var normal=Enumerable.Range(0,Count).Where(i=>!routing.Dedicated.Contains(i)).ToArray();
            Require(normal.Length>0&&routing.Policy.Test==(destination!=0));
            var groups=new List<object>{new{name="Choice",type="select",proxies=normal.Select(i=>"Line"+i).ToArray()}};
            if(routing.Dedicated.Length!=0)groups.Add(new{name="Dedicated",type="select",proxies=routing.Dedicated.Select(i=>"Line"+i).ToArray()});
            if(routing.Ports!=null)Require(routing.Ports.Values.All(p=>Owner(p)==Environment.ProcessId));
            foreach(int i in normal)probeAuth[i]="probe"+i+":"+RandomHex();
            if(routing.Ai>=0&&destination==0)probeAuth[int.MaxValue]="aiCheck:"+RandomHex();
            cfg["authentication"]=probeAuth.Values.Prepend(auth).ToArray();
            cfg["proxy-groups"]=groups.ToArray();
            cfg["rules"]=destination==0?NativeRules(routing.Policy,routing.Dedicated.Length>0,normal):
                routing.Policy.Compile(routing.Dedicated.Length>0,routing.Ports,normal);
        }
        await OwnerProcess.Run(cfg,p=>Owner(Control)==p && Owner(Tunnel)==p,ct);
        if(await ControlCall(null,false,ct)!=401)throw new LineFailure("无法确认管理入口的身份保护，已停止。");
        if(destination!=0 && lines.Any(x=>x.Trust!=null)){
            // v1.19.29 snapshots its root pool while constructing outbound adapters, before applying custom roots.
            // Re-parse the identical fixture once inside the same authenticated child. No caller-supplied payload.
            var proc=OwnerProcess;
            using var c=await Connect(Control,proc.Pid,proc.Same,ct);
            var body=JsonSerializer.Serialize(new{payload=JsonSerializer.Serialize(cfg)});
            var net=c.GetStream();
            await Send(net,$"PUT /configs HTTP/1.1\r\nHost: 127.0.0.1:{Control}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n{body}",ct);
            Require((await Read(net,ct,true)).Split(' ')[1]=="204" && proc.Same() && Owner(Tunnel)==proc.Pid);
        }
    }
    async Task<int> ControlCall(int? index,bool valid,CancellationToken ct,bool lose=false,bool dedicated=false){
        var proc=OwnerProcess;
        using var c=await Connect(Control,proc.Pid,proc.Same,ct);
        var body=index==null?"":"{\"name\":\"Line"+index+"\"}";
        string key=valid?"Authorization: Bearer "+token+"\r\n":"";
        var net=c.GetStream();
        await Send(net,$"{(index==null?"GET":"PUT")} /proxies/{(dedicated?"Dedicated":"Choice")} HTTP/1.1\r\nHost: 127.0.0.1:{Control}\r\n{key}Content-Type: application/json\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n{body}",ct);
        if(lose){c.Client.Shutdown(SocketShutdown.Send);throw new IOException();}
        var headers=await Read(net,ct,true);
        Require(proc.Same());
        int status=int.Parse(headers.Split(' ')[1],System.Globalization.CultureInfo.InvariantCulture);
        if(index!=null||!valid)return status;
        Require(status==200);
        using var json=JsonDocument.Parse(await Read(net,ct));
        var now=json.RootElement.GetProperty("now").GetString();
        Require(now!=null && now.StartsWith("Line",StringComparison.Ordinal));
        return int.Parse(now![4..],System.Globalization.CultureInfo.InvariantCulture);
    }
    internal Task<int> ReadGroup(bool dedicated,CancellationToken ct)=>ControlCall(null,true,ct,false,dedicated);
    internal async Task Select(int idx,bool lose,CancellationToken ct,bool dedicated=false){
        Require(idx>=0&&idx<Count && (Routing?.Dedicated.Contains(idx)??false)==dedicated);
        Require(await ControlCall(idx,true,ct,lose,dedicated)==204);
        Require(await ReadGroup(dedicated,ct)==idx && OwnerProcess.Same());
    }
    internal async Task<TcpClient> Dial(string authority,CancellationToken ct,int probe=-1){
        var c=await Connect(Tunnel,OwnerProcess.Pid,OwnerProcess.Same,ct);
        try{
            await ClientWire.Establish(c,authority,Basic(probe<0?auth:probeAuth[probe]),ct);
            Require(OwnerProcess.Same());
            return c;
        }catch{c.Dispose();throw;}
    }
    public void Dispose()=>OwnerProcess.Dispose();
}
