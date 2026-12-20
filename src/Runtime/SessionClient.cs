using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using DshProxy.Core;

namespace DshProxy.Runtime;

// An application owns one ordinary HttpClient. It supplies the requests,
// reads the responses and disposes the client. No default-proxy changes.
[SupportedOSPlatform("windows")]
public static class SessionClient
{
    public static HttpClient Open(SecureString applicationPassword)=>new(new Router(applicationPassword,null));

    // No caller-selectable route or network endpoint. Test mode requires
    // the isolated desktop to confirm this PID and own the target socket.
    public static HttpClient OpenIsolated(SecureString key,int port,string testCertificate){
        if(port is <20000 or >65535)throw new ArgumentException();
        return new(new Router(key,new(port,X509CertificateLoader.LoadCertificate(Convert.FromBase64String(testCertificate)))));
    }
    sealed record Fixture(int Port,X509Certificate2 Certificate);
    sealed record Choice(Caller Owner,string Instance,int Generation,int Version,string Host,AppRoute Route);
    sealed class ConnectionPlan(Choice choice)
    {
        public readonly Choice Choice=choice;
        public int Attempts;
    }
    sealed class Router:DelegatingHandler
    {
        readonly SecureString secret;
        readonly Fixture? fixture;
        readonly AppPolicy policy;
        static readonly HttpRequestOptionsKey<ConnectionPlan> Key=new("LocalProxy.Session.16");
        static void Check(bool ok){if(!ok)throw new HttpRequestException("route_unavailable");}
        string Password()=>new NetworkCredential("",secret).Password;
        internal Router(SecureString key,Fixture? lab){
            Check(key.Length==36);
            secret=key.Copy();secret.MakeReadOnly();
            Check(Password().All(char.IsAsciiHexDigit));
            fixture=lab;
            policy=new(Policy.Read(File.ReadAllText(Path.Combine(LocalBus.Installed,"fixtures","policy.json"))),lab!=null);
            var h=new SocketsHttpHandler{
                UseProxy=false,UseCookies=false,AllowAutoRedirect=false,
                ConnectCallback=OpenStream,ConnectTimeout=TimeSpan.FromSeconds(12),
                PooledConnectionLifetime=TimeSpan.Zero,PooledConnectionIdleTimeout=TimeSpan.Zero,
                MaxResponseHeadersLength=32,
                PlaintextStreamFilter=async (ctx,ct)=>{
                    try{
                        await StillCurrent(Plan(ctx.InitialRequestMessage).Choice,ct).ConfigureAwait(false);
                        return ctx.PlaintextStream;
                    }catch{ctx.PlaintextStream.Dispose();throw;}
                }
            };
            if(lab!=null)h.SslOptions.CertificateChainPolicy=new X509ChainPolicy{
                TrustMode=X509ChainTrustMode.CustomRootTrust,CustomTrustStore={lab.Certificate},
                DisableCertificateDownloads=true,RevocationMode=X509RevocationMode.NoCheck
            };
            InnerHandler=h;
        }
        protected override void Dispose(bool disposing){
            base.Dispose(disposing);
            if(disposing){secret.Dispose();fixture?.Certificate.Dispose();}
        }
        static ConnectionPlan Plan(HttpRequestMessage m)=>m.Options.TryGetValue(Key,out var p)&&p!=null?p:throw new HttpRequestException();
        protected override HttpResponseMessage Send(HttpRequestMessage m,CancellationToken ct)
            =>throw new NotSupportedException("Use SendAsync");
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage m,CancellationToken ct){
            var u=m.RequestUri;
            Check(AppPolicy.TryTarget(u?.OriginalString,out _)&&u!.Scheme=="https"&&u.Port==443&&
                m.Method!=HttpMethod.Connect&&!m.Headers.Contains("Host")&&!m.Headers.Contains("Proxy-Authorization")&&
                !m.Headers.Contains("Upgrade")&&m.Version.Major<=1);
            string host=u!.IdnHost.ToLowerInvariant();
            Check(fixture==null||SessionFixture.Kind(host)!=""||host=="sub.ordinary.invalid");
            m.Version=HttpVersion.Version11;m.VersionPolicy=HttpVersionPolicy.RequestVersionExact;
            m.Headers.ConnectionClose=true;
            m.Options.Set(Key,new ConnectionPlan(await Resolve(host,ct).ConfigureAwait(false)));
            return await base.SendAsync(m,ct).ConfigureAwait(false);
        }
        async Task<Choice> Resolve(string host,CancellationToken ct){
            var q=SessionQuery.Create(Password(),Environment.ProcessId,host);
            Caller? peer=null;
            string text=await LocalBus.Call(q,fixture!=null,p=>peer=p).WaitAsync(TimeSpan.FromSeconds(4),ct).ConfigureAwait(false);
            using var doc=JsonDocument.Parse(text);
            var r=doc.RootElement;
            Check(peer?.Channel=="desktop"&&r.GetProperty("ok").GetBoolean()&&r.GetProperty("product").GetString()=="0.23.0"&&
                r.GetProperty("evidence").GetString()==(fixture==null?"v2":"loopback"));
            var data=r.GetProperty("data");
            if(fixture!=null)Check(data.GetProperty("nativePort").GetInt32()==fixture.Port&&
                data.GetProperty("publicCert").GetString()==Convert.ToBase64String(fixture.Certificate.RawData));
            var route=data.GetProperty("application").Deserialize<AppRoute>(Request.Format)!;
            if(route.Action=="reject")throw new HttpRequestException("route_denied");
            Check(route.Serial>0&&route.Action is "native" or "general" or "dedicated"&&route.Scope=="opt_in_https_443"&&
                route.Preferred==route.Action&&!route.Fallback&&route.PolicyVersion==policy.Revision&&
                policy.Decide(host,[],true,true).Action==route.Action&&
                (route.Action=="native"?route.Entry==null&&route.Node==null:route.Entry is >=20000 and <=65535&&route.Node!=null));
            return new(peer!,r.GetProperty("instance").GetString()!,r.GetProperty("generation").GetInt32(),
                r.GetProperty("version").GetInt32(),host,route);
        }
        async Task StillCurrent(Choice c,CancellationToken ct){
            if(await Resolve(c.Host,ct).ConfigureAwait(false)!=c)throw new HttpRequestException("route_changed");
        }
        static bool Alive(Caller owner){
            using var p=Process.GetProcessById(owner.Pid);
            return !p.HasExited&&p.StartTime.ToFileTimeUtc()==owner.Started&&
                string.Equals(p.MainModule?.FileName,Path.Combine(LocalBus.Installed,"DshProxy.exe"),StringComparison.OrdinalIgnoreCase);
        }
        async ValueTask<Stream> OpenStream(SocketsHttpConnectionContext ctx,CancellationToken ct){
            var plan=Plan(ctx.InitialRequestMessage);
            var c=plan.Choice;
            Check(Interlocked.Increment(ref plan.Attempts)==1&&ctx.DnsEndPoint.Port==443&&
                ctx.DnsEndPoint.Host.Equals(c.Host,StringComparison.OrdinalIgnoreCase));
            await StillCurrent(c,ct).ConfigureAwait(false);
            bool direct=c.Route.Action=="native";
            TcpClient? socket=null;
            try{
                if(direct&&fixture==null){
                    var ips=await Dns.GetHostAddressesAsync(c.Host+".",ct).ConfigureAwait(false);
                    var local=NetworkInterface.GetAllNetworkInterfaces().SelectMany(n=>n.GetIPProperties().UnicastAddresses).Select(v=>v.Address);
                    Check(SessionAddress.SafeSet(ips,local));
                    await StillCurrent(c,ct).ConfigureAwait(false);
                    socket=new(ips[0].AddressFamily);
                    await socket.ConnectAsync(ips[0],443,ct).ConfigureAwait(false);
                }else{
                    int port=direct?fixture!.Port:c.Route.Entry!.Value;
                    Check(Alive(c.Owner)&&TcpOwner.Listener(TcpOwner.Table(false,port),port)==c.Owner.Pid);
                    socket=new(AddressFamily.InterNetwork);
                    await socket.ConnectAsync(IPAddress.Loopback,port,ct).ConfigureAwait(false);
                    int peer=((IPEndPoint)socket.Client.LocalEndPoint!).Port;
                    Check(Alive(c.Owner)&&TcpOwner.PeerOwned(TcpOwner.Table(true,port),port,peer,c.Owner.Pid));
                }
                await StillCurrent(c,ct).ConfigureAwait(false);
                var stream=socket.GetStream();
                if(!direct){
                    string basic=Convert.ToBase64String(Encoding.ASCII.GetBytes("v2:"+Password()));
                    byte[] connect=Encoding.ASCII.GetBytes($"CONNECT {c.Host}:443 HTTP/1.1\r\nHost: {c.Host}:443\r\nProxy-Authorization: Basic {basic}\r\n\r\n");
                    try{await stream.WriteAsync(connect,ct).ConfigureAwait(false);}
                    finally{CryptographicOperations.ZeroMemory(connect);}
                    var reply="HTTP/1.1 200 Connection established\r\n\r\n"u8.ToArray();
                    var bytes=new byte[reply.Length];
                    await stream.ReadExactlyAsync(bytes,ct).ConfigureAwait(false);
                    Check(bytes.AsSpan().SequenceEqual(reply));
                }
                return stream;
            }catch{socket?.Dispose();throw;}
        }
    }
}
