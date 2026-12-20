using DshProxy.Core;
using DshProxy.Desktop.Proxy;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using static DshProxy.Desktop.Proxy.Wire;

namespace DshProxy.Desktop;

// Test-only drivers. Neither client consults V2 for routes. Both use their own
// framework's process proxy settings; the DNS guards can only lead to loopback.
internal sealed class SessionClients : IDisposable
{
    internal const string Native="v16-000000000000.unknown.invalid";
    internal readonly KernelJob Job=new();
    internal readonly Process Child;
    readonly FileStream image;
    readonly Task<string> warnings;
    internal readonly string Stack;
    internal int Connects{get;private set;}=-1;
    const string NodeScript="""
        const read=require('node:readline').createInterface({input:process.stdin});
        const http=require('node:http'),https=require('node:https');
        const lookup=(_,opts,done)=>opts.all?done(null,[{address:'127.0.0.1',family:4}]):done(null,'127.0.0.1',4);
        console.log('ready');
        read.on('line',line=>{
          const u=new URL(line);
          const client=u.protocol==='https:'?https:http;
          let done=false;
          function finish(x){if(!done){done=true;console.log(x)}}
          const req=client.get(u,{lookup,family:4,timeout:6000},r=>{
            let data='';
            r.on('data',chunk=>{if((data+=chunk).length>100)req.destroy()});
            r.on('end',()=>finish(r.statusCode===200&&/^[0-9A-F]{64}$/i.test(data)?data:'http'+r.statusCode));
            r.on('error',()=>finish('closed'));
          });
          req.on('timeout',()=>req.destroy());
          req.on('error',e=>finish(e.code==='ERR_TLS_CERT_ALTNAME_INVALID'?'name':'closed'));
        });
        read.on('close',()=>process.exit(0));
        """;
    internal SessionClients(SessionEntry entry,AppOrigin origin,string folder,bool node,bool trust=true){
        Stack=node?"node":"net";
        var exe=EngineFile.Local(node?Path.Combine(AppContext.BaseDirectory,"engine","node.exe"):Environment.ProcessPath!);
        image=File.OpenRead(exe);
        try{
            if(node)Require(Convert.ToHexString(SHA256.HashData(image))=="247E9693D316DA9857E44990E5E11709F596F18112251B8026EC6EED80BDF38A");
            string dir=EngineFile.Local(Path.Combine(folder,"client-"+Guid.NewGuid().ToString("N")));
            Directory.CreateDirectory(dir);
            string file=Path.Combine(dir,"roots.pem");
            File.WriteAllText(file,PemEncoding.WriteString("CERTIFICATE",Convert.FromBase64String(origin.PublicCert))+
                (trust?"\n"+entry.Identity.PublicPem:""));
            string proxy="https://127.0.0.1:"+entry.Port;
            var info=new ProcessStartInfo(exe){
                WorkingDirectory=dir,CreateNoWindow=true,UseShellExecute=false,
                RedirectStandardInput=true,RedirectStandardOutput=true,RedirectStandardError=true,
                StandardInputEncoding=new UTF8Encoding(false),StandardOutputEncoding=new UTF8Encoding(false)
            };
            info.Environment.Clear();
            foreach(string key in new[]{"SystemRoot","WINDIR","SystemDrive"})info.Environment[key]=Environment.GetEnvironmentVariable(key);
            foreach(string key in new[]{"APPDATA","LOCALAPPDATA","HOME","TMP","TEMP","USERPROFILE"})info.Environment[key]=dir;
            info.Environment["HTTPS_PROXY"]=info.Environment["HTTP_PROXY"]=proxy;
            info.Environment["NO_PROXY"]=Native;
            if(node){
                info.Environment["NODE_EXTRA_CA_CERTS"]=file;
                info.ArgumentList.Add("--use-env-proxy");
                info.ArgumentList.Add("-e");info.ArgumentList.Add(NodeScript);
            }else{
                info.Environment["DOTNET_ROOT"]=Path.GetFullPath(Path.Combine(RuntimeEnvironment.GetRuntimeDirectory(),"..","..",".."));
                info.ArgumentList.Add("--v23-peer");
            }
            Child=Process.Start(info)??throw new InvalidOperationException();
            try{
                Job.Adopt(Child);
                Require(KernelJob.Image(Child,exe));
                Require(Job.Includes(Child));
                warnings=Child.StandardError.ReadToEndAsync();
                if(!node)Child.StandardInput.WriteLine($"{Environment.ProcessId} {entry.Port} {origin.NativePort}");
            }catch{
                if(!Child.HasExited)Child.Kill();
                Child.Dispose();throw;
            }
        }catch{image.Dispose();Job.Dispose();throw;}
    }
    internal async Task<string> Line(CancellationToken ct){
        var result=await Child.StandardOutput.ReadLineAsync(ct).AsTask().WaitAsync(TimeSpan.FromSeconds(10),ct);
        return result is {Length:<=70}?result:throw new InvalidDataException();
    }
    internal async Task<string> Get(string name,int port,string nonce,bool plain,CancellationToken ct){
        Require(SessionFixture.Kind(name)!=""&&port is >=20000 and <=65535&&nonce.Length==36&&nonce.All(char.IsAsciiHexDigit));
        Child.StandardInput.WriteLine($"{(plain?"http":"https")}://{name}:{port}/{nonce}");
        var line=await Line(ct);
        if(Stack=="node")return line;
        var parts=line.Split('|');
        Require(parts.Length==2);
        Connects=int.Parse(parts[0]);
        return parts[1];
    }
    internal async Task End(CancellationToken ct){
        Child.StandardInput.Close();
        await Child.WaitForExitAsync(ct).WaitAsync(TimeSpan.FromSeconds(6),ct);
        Require(Child.ExitCode==0&&(await warnings).Length<8192);
    }
    public void Dispose(){
        Job.Dispose();Child.Dispose();image.Dispose();
    }

    // Independent .NET transport. Certificate trust belongs only to this
    // handler; no proxy object, redirect callback or credentials are supplied.
    internal static async Task<int> Framework(){
        if(!Console.IsInputRedirected||!Console.IsOutputRedirected)return 2;
        try{
            using var end=new CancellationTokenSource(TimeSpan.FromSeconds(100));
            string[] parts=(await Console.In.ReadLineAsync(end.Token))!.Split(' ');
            if(parts.Length!=3)return 2;
            int pid=int.Parse(parts[0]),entry=int.Parse(parts[1]),native=int.Parse(parts[2]);
            if(pid<=0||pid==Environment.ProcessId||entry==native||Owner(entry)!=pid||Owner(native)!=pid)return 2;
            using var parent=Process.GetProcessById(pid);
            if(!KernelJob.Image(parent,Environment.ProcessPath!)||!ClientIdentity.SameLogin(parent))return 2;
            string address="https://127.0.0.1:"+entry;
            Require(Environment.GetEnvironmentVariable("HTTPS_PROXY")==address&&
                Environment.GetEnvironmentVariable("HTTP_PROXY")==address&&Environment.GetEnvironmentVariable("NO_PROXY")==Native);
            var trust=new X509ChainPolicy{TrustMode=X509ChainTrustMode.CustomRootTrust,
                DisableCertificateDownloads=true,RevocationMode=X509RevocationMode.Offline};
            trust.CustomTrustStore.ImportFromPemFile("roots.pem");
            using var handler=new SocketsHttpHandler {UseCookies=false,AllowAutoRedirect=false,ConnectTimeout=TimeSpan.FromSeconds(4)};
            handler.SslOptions.CertificateChainPolicy=trust;
            handler.SslOptions.AllowTlsResume=false;
            int connects=0;
            handler.ConnectCallback=async(ctx,ct)=>{
                Interlocked.Increment(ref connects);
                var ep=ctx.DnsEndPoint;
                Require(ep.Host=="127.0.0.1"&&ep.Port==entry||ep.Port==native&&SessionFixture.Kind(ep.Host)!="");
                var s=new TcpClient(AddressFamily.InterNetwork);
                try{
                    await s.ConnectAsync(IPAddress.Loopback,ep.Port,ct);
                    Require(!parent.HasExited&&Owner(ep.Port,((IPEndPoint)s.Client.LocalEndPoint!).Port)==pid);
                    return s.GetStream();
                }catch{s.Dispose();throw;}
            };
            using var http=new HttpClient(handler){Timeout=TimeSpan.FromSeconds(7),MaxResponseContentBufferSize=256};
            Console.WriteLine("ready");
            while(await Console.In.ReadLineAsync(end.Token) is {} url){
                int before=Volatile.Read(ref connects);
                void Result(string value)=>Console.WriteLine($"{Volatile.Read(ref connects)-before}|{value}");
                var u=new Uri(url);
                Require(u.Scheme is "http" or "https"&&u.Port==native&&SessionFixture.Kind(u.Host)!=""&&
                    u.UserInfo==""&&u.PathAndQuery.Length==37&&u.PathAndQuery[1..].All(char.IsAsciiHexDigit));
                try{
                    using var response=await http.GetAsync(u,end.Token);
                    string body=await response.Content.ReadAsStringAsync(end.Token);
                    Result(response.IsSuccessStatusCode&&body.Length==64&&body.All(char.IsAsciiHexDigit)?
                        body:"http"+(int)response.StatusCode);
                }catch(HttpRequestException e){Result(e.HttpRequestError==HttpRequestError.ProxyTunnelError?"proxy":"closed");}
                catch(TaskCanceledException){Result("timeout");}
            }
            return 0;
        }catch{return 1;}
    }
}
