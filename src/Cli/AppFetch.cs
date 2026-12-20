using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using DshProxy.Core;
using DshProxy.Runtime;
using static DshProxy.Cli.Wire;

namespace DshProxy.Cli;

// This application owns its HTTP stack. It cannot set the machine proxy,
// request a probe identity or obtain an entry password from the desktop.
[SupportedOSPlatform("windows")]
internal static partial class AppFetch
{
    static readonly Lazy<(AppPolicy Live,AppPolicy Lab,string Revision)> ClientRules=new(()=>{
        var policy=Samples.Load();
        var live=new AppPolicy(policy);
        return (live,new AppPolicy(policy,true),live.Revision);
    });
    sealed record Selection(string Host,Caller Owner,string Instance,int Generation,int Version,AppRoute Path);
    static async Task<Selection> Select(string host,bool lab,CancellationToken ct){
        Require(ExplicitPolicy.Valid(host));
        Caller? owner=null;
        var q=new Request("explain",Request.Id(),Domain:host);
        string raw=await LocalBus.Call(q,lab,p=>owner=p).WaitAsync(ct);
        using var doc=JsonDocument.Parse(raw);
        var r=doc.RootElement;
        if(r.GetProperty("code").GetString()=="not_running")throw new NoDesktop();
        Require(owner?.Channel=="desktop"&&r.GetProperty("ok").GetBoolean()&&
            r.GetProperty("product").GetString()=="0.19.0"&&r.GetProperty("evidence").GetString()==(lab?"loopback":"v2"));
        var path=r.GetProperty("data").GetProperty("application").Deserialize<AppRoute>(Request.Format)!;
        Require(!path.Fallback&&path.Scope=="opt_in_https_443"&&path.Action is "general" or "dedicated" or "native" or "reject");
        if(path.Action!="reject"){
            Require(path.Action==path.Preferred&&path.Serial>0);
            Require(path.Action=="native"?path.Entry==null&&path.Node==null:path.Entry is >=20000 and <=65535&&path.Node!=null);
            var policy=ClientRules.Value;
            Require(path.PolicyVersion==policy.Revision&&
                (lab?policy.Lab:policy.Live).Decide(host,[],true,true).Action==path.Action);
        }
        return new(host,owner!,r.GetProperty("instance").GetString()!,r.GetProperty("generation").GetInt32(),
            r.GetProperty("version").GetInt32(),path);
    }

    static bool Same(Caller peer){
        using var p=Process.GetProcessById(peer.Pid);
        return !p.HasExited&&p.StartTime.ToFileTimeUtc()==peer.Started&&
            string.Equals(p.MainModule?.FileName,Path.Combine(AppContext.BaseDirectory,"DshProxy.exe"),StringComparison.OrdinalIgnoreCase);
    }

    sealed class NoDesktop:IOException;
    sealed class Redirect:IOException;
    sealed class Changed:IOException;
    sealed class Declined:IOException;
    // A decision cannot be replayed across desktop, session, node, rules or listener changes.
    static async Task Transfer(Uri uri,Selection selected,string? password,Fixture? fixture,
        Func<HttpContent,CancellationToken,Task> receive,CancellationToken ct){
        var plan=selected.Path;
        if(plan.Action=="reject")throw new Declined();
        var host=uri.IdnHost;
        bool lab=fixture!=null;
        Require(selected.Host==host&&uri.Scheme=="https"&&uri.Port==443&&string.IsNullOrEmpty(uri.UserInfo)&&ExplicitPolicy.Valid(host));
        if(lab)Require(fixture!.Host==host&&PermittedFixture(host));
        async Task Current(CancellationToken token){
            if(selected!=await Select(host,lab,token))throw new Changed();
        }
        int attempts=0;
        async ValueTask<Stream> Open(SocketsHttpConnectionContext context,CancellationToken token){
            Require(Interlocked.Increment(ref attempts)==1&&context.DnsEndPoint.Host==host&&context.DnsEndPoint.Port==443);
            await Current(token);
            var owner=selected.Owner;
            // No DNS on a proxy branch. Native lab traffic is restricted to the
            // verified test desktop and cannot resolve or dial an external address.
            TcpClient? client=null;
            try{
                if(plan.Action=="native"){
                    if(fixture!=null)
                        client=await Connect(fixture.NativePort,owner.Pid,()=>Same(owner),token);
                    else{
                        client=new TcpClient();
                        await client.ConnectAsync(host,443,token);
                    }
                }else{
                    Require(password is {Length:36}&&password.All(char.IsAsciiHexDigit));
                    client=await Connect(plan.Entry!.Value,owner.Pid,()=>Same(owner),token);
                }
                await Current(token);
                var stream=client.GetStream();
                if(plan.Action!="native"){
                    string basic=Convert.ToBase64String(Encoding.ASCII.GetBytes("v2:"+password));
                    await Send(stream,$"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\nProxy-Authorization: Basic {basic}\r\n\r\n",token);
                    var reply=await Read(stream,token,true);
                    if(!reply.StartsWith("HTTP/1.1 200 ",StringComparison.Ordinal))throw new Declined();
                }
                return stream;
            }catch{client?.Dispose();throw;}
        }
        using var handler=new SocketsHttpHandler{
            UseProxy=false,AllowAutoRedirect=false,UseCookies=false,ConnectCallback=Open,
            ConnectTimeout=TimeSpan.FromSeconds(15),MaxResponseHeadersLength=32,
            PlaintextStreamFilter=async (context,token)=>{
                await Current(token);
                return context.PlaintextStream;
            }
        };
        // Normal calls rely solely on Windows TLS and hostname verification.
        // In the offline harness a private root is scoped to this one request.
        using var trust=fixture==null?null:X509CertificateLoader.LoadCertificate(Convert.FromBase64String(fixture.PublicCert));
        if(trust!=null)handler.SslOptions.CertificateChainPolicy=new X509ChainPolicy{
            TrustMode=X509ChainTrustMode.CustomRootTrust,CustomTrustStore={trust},
            DisableCertificateDownloads=true,RevocationMode=X509RevocationMode.NoCheck
        };
        using var http=new HttpClient(handler){Timeout=Timeout.InfiniteTimeSpan};
        using var request=new HttpRequestMessage(HttpMethod.Get,uri){
            Version=HttpVersion.Version11,VersionPolicy=HttpVersionPolicy.RequestVersionExact
        };
        request.Headers.ConnectionClose=true;
        using var response=await http.SendAsync(request,HttpCompletionOption.ResponseHeadersRead,ct);
        if((int)response.StatusCode is >=300 and <400)throw new Redirect();
        Require(response.StatusCode==HttpStatusCode.OK&&attempts==1);
        await receive(response.Content,ct);
    }

    static string Input(){
        var text=new StringBuilder();
        while(true){
            var key=Console.ReadKey(true);
            if(key.Key==ConsoleKey.Enter){Console.WriteLine();return text.ToString();}
            if(key.Key==ConsoleKey.Backspace){if(text.Length!=0)text.Length--;continue;}
            if(key.KeyChar>=' '){if(text.Length>=2048)throw new InvalidDataException();text.Append(key.KeyChar);}
        }
    }

    public static async Task<int> Run(){
        if(Console.IsInputRedirected||Console.IsOutputRedirected)return 2;
        try{
            Console.WriteLine("仅本次 HTTPS 下载使用当前桌面规则。不会自动重试或跟随跳转。");
            Console.Write("粘贴 HTTPS 地址后回车（不回显） ");
            string raw=Input();
            if(!AppPolicy.TryTarget(raw,out var uri)||uri!.IdnHost.EndsWith(".invalid",StringComparison.OrdinalIgnoreCase)){
                Console.Error.WriteLine("请输入完整的 HTTPS 地址。仅支持域名、443 端口，地址中不能包含账号、密码或片段。");return 2;
            }
            using var limit=new CancellationTokenSource(TimeSpan.FromMinutes(5));
            var ct=limit.Token;
            var selected=await Select(uri!.IdnHost,false,ct);
            Console.WriteLine(selected.Path.Action switch{
                "general"=>"将使用通用组。","dedicated"=>"将使用 AI 专用组。","native"=>"将通过本机网络直接连接。",
                _=>"当前规则或会话不允许连接。请检查桌面状态。"});
            if(selected.Path.Action=="reject")return 2;
            string? password=null;
            if(selected.Path.Action!="native"){
                Console.Write("输入本机 V2 应用入口密码（不回显） ");
                password=Input();
            }
            if(new DriveInfo(Path.GetPathRoot(Environment.CurrentDirectory)!).DriveType!=DriveType.Fixed)return 2;
            string name="download-"+Request.Id()+".bin";
            Console.WriteLine($"按 Y 确认将下载内容保存到当前目录的 {name}，其他键取消。");
            if(Console.ReadKey(true).Key!=ConsoleKey.Y)return 2;
            await Transfer(uri,selected,password,null,async(content,token)=>{
                // Do not expose an incomplete response as a completed file.
                await content.LoadIntoBufferAsync(64*1024*1024,token);
                string part=name+".part";
                long length;
                using(var file=new FileStream(part,FileMode.CreateNew,FileAccess.Write,FileShare.None)){
                    await content.CopyToAsync(file,token);
                    length=file.Length;
                }
                File.Move(part,name,false);
                Console.WriteLine($"下载完成，共 {length} 字节。");
            },ct);
            return 0;
        }catch{Console.Error.WriteLine("未完成下载。请检查当前会话、应用认证和目标。没有尝试其他路径。");return 1;}
    }


}
