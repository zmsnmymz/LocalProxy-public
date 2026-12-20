using System.Net;
using System.Net.Sockets;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using static DshProxy.Cli.Wire;

namespace DshProxy.Cli;

internal sealed class LabPath:IAsyncDisposable
{
    readonly TcpListener a=Listener(),b=Listener(),target=Listener();
    readonly CancellationTokenSource stop=new();
    readonly byte[] receiptKey=RandomNumberGenerator.GetBytes(32);
    readonly string aPass=Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
    readonly string bPass=Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
    readonly X509Certificate2 cert;
    readonly Task[] accept;
    readonly List<Task> handlers=[];
    public int A=>Number(a);
    public int B=>Number(b);
    public int Received,Lost,Delayed,Tunnels;
    public string? LastLost,LastDelayed;
    public volatile int CorePid;
    public LabPath(){
        using var key=ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request=new CertificateRequest("CN=probe.invalid",key,HashAlgorithmName.SHA256);
        var san=new SubjectAlternativeNameBuilder();san.AddDnsName("probe.invalid");
        request.CertificateExtensions.Add(san.Build());
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection{new("1.3.6.1.5.5.7.3.1")},true));
        using var generated=request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-2),DateTimeOffset.UtcNow.AddHours(1));
        var pfx=generated.Export(X509ContentType.Pkcs12);
        try{cert=X509CertificateLoader.LoadPkcs12(pfx,null,X509KeyStorageFlags.UserKeySet);}
        finally{CryptographicOperations.ZeroMemory(pfx);}
        accept=[Accept(a,aPass),Accept(b,bPass),Accept(target,null)];
    }
    async Task Accept(TcpListener server,string? pass){
        var ct=stop.Token;
        try{
            while(true){
                var c=await server.AcceptTcpClientAsync(ct);
                lock(handlers){
                    if(handlers.Count>=96){c.Dispose();continue;}
                    handlers.Add(Serve(c,pass,ct));
                }
            }
        }catch(Exception)when(ct.IsCancellationRequested){}
    }
    async Task Serve(TcpClient c,string? pass,CancellationToken token){
        using(c)
        using(var limit=CancellationTokenSource.CreateLinkedTokenSource(token)){
            limit.CancelAfter(15000);
            var ct=limit.Token;
            try{
                c.NoDelay=true;
                var peer=(IPEndPoint)c.Client.RemoteEndPoint!;
                var self=(IPEndPoint)c.Client.LocalEndPoint!;
                int expected=pass==null?Environment.ProcessId:CorePid;
                if(expected<=0 || !peer.Address.Equals(IPAddress.Loopback) || peer.Port<20000 ||
                    Owner(peer.Port,self.Port)!=expected)return;
                var stream=c.GetStream();
                if(pass==null){await HandleTarget(stream,ct);return;}
                var header=await Read(stream,ct,true);
                
                if(!header.StartsWith("CONNECT probe.invalid:443 HTTP/1.",StringComparison.Ordinal))return;
                Interlocked.Increment(ref Tunnels);
                using var link=await Connect(Number(target),Environment.ProcessId,()=>true,ct);
                var upstream=link.GetStream();
                await Send(upstream,pass+"\n",ct);
                await Send(stream,"HTTP/1.1 200 Connection established\r\n\r\n",ct);
                var fwd=stream.CopyToAsync(upstream,8192,ct);
                var back=upstream.CopyToAsync(stream,8192,ct);
                await Task.WhenAny(fwd,back);
                limit.Cancel();
                await Task.WhenAll(fwd,back);
            }catch(Exception e)when(e is IOException or SocketException or OperationCanceledException or AuthenticationException){}
        }
    }
    string Signature(string line,string message)=>Convert.ToHexString(HMACSHA256.HashData(receiptKey,Encoding.ASCII.GetBytes(line+"|"+message)));
    async Task HandleTarget(Stream s,CancellationToken ct){
        string peer=await Read(s,ct);
        string line=peer==aPass?"A":peer==bPass?"B":throw new InvalidDataException();
        using var tls=new SslStream(s);
        await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions{ServerCertificate=cert,
            EnabledSslProtocols=SslProtocols.Tls12,CertificateRevocationCheckMode=X509RevocationMode.NoCheck},ct);
        while(true){
            string message=await Read(tls,ct);
            if(message.Length!=35 || message[2]!=':' || !message[3..].All(char.IsAsciiHexDigit))return;
            Interlocked.Increment(ref Received);
            if(message.StartsWith("TO:",StringComparison.Ordinal)){LastDelayed=line;Interlocked.Increment(ref Delayed);await Task.Delay(2000,ct);return;}
            if(message.StartsWith("NO:",StringComparison.Ordinal)){LastLost=line;Interlocked.Increment(ref Lost);return;}
            if(!message.StartsWith("OK:",StringComparison.Ordinal))return;
            await Send(tls,line+" "+Signature(line,message)+"\n",ct);
        }
    }
    public async Task<SslStream> Tunnel(LabKernel core,CancellationToken ct,bool badName=false){
        var c=await core.Open(true,ct);
        var nameMismatch=false;
        var s=new SslStream(c.GetStream(),false,(_,_,_,errors)=>{
            nameMismatch=errors==SslPolicyErrors.RemoteCertificateNameMismatch;
            return errors==SslPolicyErrors.None;
        });
        try{
            var chain=new X509ChainPolicy{TrustMode=X509ChainTrustMode.CustomRootTrust,RevocationMode=X509RevocationMode.NoCheck,
                DisableCertificateDownloads=true};
            chain.CustomTrustStore.Add(cert);
            await s.AuthenticateAsClientAsync(new SslClientAuthenticationOptions{TargetHost=badName?"wrong.invalid":"probe.invalid",
                CertificateChainPolicy=chain,EnabledSslProtocols=SslProtocols.Tls12},ct);
            return s;
        }catch(AuthenticationException)when(badName && !nameMismatch){
            s.Dispose();c.Dispose();throw new InvalidDataException();
        }catch{s.Dispose();c.Dispose();throw;}
    }
    public async Task<string> Probe(SslStream s,string? expected,string test,CancellationToken ct,string mode="OK"){
        var msg=mode+":"+Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
        int count=Volatile.Read(ref Received);
        await Send(s,msg+"\n",ct);
        string reply=await Read(s,ct);
        string observed=reply.Split(' ')[0];
        Require(observed is "A" or "B" && (expected==null || observed==expected));
        string proof=Signature(observed,msg);
        Require(Volatile.Read(ref Received)==count+1 && reply==observed+" "+proof);
        if(expected!=null)Console.WriteLine($"PASS  {test}  ·  目标回执 {observed}  ·  校验摘要 {proof[..12]}");
        return observed+" HMAC "+proof[..12];
    }
    public async Task VerifyNew(LabKernel core,string line,string label,CancellationToken ct){
        using var s=await Tunnel(core,ct);
        await Probe(s,line,label,ct);
    }
    public async ValueTask DisposeAsync(){
        int[] ports=[A,B,Number(target)];
        stop.Cancel();a.Stop();b.Stop();target.Stop();
        await Task.WhenAll(accept);
        await Task.WhenAll(handlers);
        stop.Dispose();
        string? name;
        using(var k=cert.GetECDsaPrivateKey())name=(k as ECDsaCng)?.Key.KeyName;
        cert.Dispose();CryptographicOperations.ZeroMemory(receiptKey);
        Require(OperatingSystem.IsWindows() && name!=null && !CngKey.Exists(name));
        Console.WriteLine("PASS  本轮 Schannel 临时密钥容器已释放");
        Require(ports.All(p=>Owner(p)==0));
    }
}
