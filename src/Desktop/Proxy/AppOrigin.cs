using System.Collections.Concurrent;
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

// Instrument the destination, independently of the client's route reports.
// Native requires the actual opt-in process as the socket owner. Proxy peers
// are mapped by LoopStation from the verified upstream process and port.
internal sealed class AppOrigin:IAsyncDisposable
{
    readonly X509Certificate2 certificate;
    readonly byte[] key=RandomNumberGenerator.GetBytes(32);
    readonly ConcurrentDictionary<string,string> receipts=new();
    readonly CancellationTokenSource stop=new();
    readonly TcpListener listener;
    readonly Task loop;
    int accepted,native,relayed;
    internal volatile bool AllowRelay;
    internal int Relayed=>Volatile.Read(ref relayed);
    internal volatile Func<string,string,string,string,string?>? Navigate;
    internal volatile int Client;
    internal volatile bool Redirect;
    internal volatile TaskCompletionSource? Waiting,Resume;
    internal volatile TaskCompletionSource? DuringTls,ContinueTls;
    internal volatile string LastPeer="none";
    internal string PublicCert=>Convert.ToBase64String(certificate.RawData);
    internal int NativePort=>Number(listener);
    internal int Hits=>receipts.Count;
    internal int Accepted=>Volatile.Read(ref accepted);
    internal int Native=>Volatile.Read(ref native);
    internal AppOrigin(){
        using var k=ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request=new CertificateRequest("CN=ordinary.invalid",k,HashAlgorithmName.SHA256);
        var names=new SubjectAlternativeNameBuilder();
        foreach(string s in new[]{ExplicitPolicy.Ordinary,ExplicitPolicy.Private,ExplicitPolicy.Similar,
            "store.steampowered.com.invalid","cdn.steamcontent.com.invalid","www.bilibili.com.invalid",
            "auth.gaijinent.com.invalid","nested.xz.pphimalayanrt.com.invalid"})names.AddDnsName(s);
        foreach(var zone in SessionFixture.Zones)names.AddDnsName("*."+zone);
        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection{new("1.3.6.1.5.5.7.3.1")},true));
        using var generated=request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5),DateTimeOffset.UtcNow.AddHours(1));
        var pfx=generated.Export(X509ContentType.Pkcs12);
        try{certificate=X509CertificateLoader.LoadPkcs12(pfx,null,X509KeyStorageFlags.UserKeySet);}
        finally{CryptographicOperations.ZeroMemory(pfx);}
        listener=Listener();loop=Task.Run(Accept);
    }
    async Task Accept(){
        try{
            while(!stop.IsCancellationRequested){
                using var c=await listener.AcceptTcpClientAsync(stop.Token);
                int peer=((IPEndPoint)c.Client.RemoteEndPoint!).Port;
                int pid=Owner(peer,NativePort);
                if(AllowRelay&&pid==Environment.ProcessId){
                    Interlocked.Increment(ref relayed);
                    await Reply(c,"relay",null);
                }else{
                    Interlocked.Increment(ref native);
                    if(Client>0&&pid==Client)await Reply(c,"native",null);
                }
            }
        }catch when(stop.IsCancellationRequested){}
    }
    string Sign(string q,string host,string from)=>Convert.ToHexString(
        HMACSHA256.HashData(key,Encoding.ASCII.GetBytes(q+"/"+host+"/"+from)));
    internal bool Confirm(string q,string host,string from,string proof)=>
        receipts.TryGetValue(q,out var actual)&&actual==from&&proof==Sign(q,host,from);
    internal async Task Reply(TcpClient c,string source,string? mapped){
        LastPeer=source;
        Interlocked.Increment(ref accepted);
        using var time=CancellationTokenSource.CreateLinkedTokenSource(stop.Token);
        time.CancelAfter(12000);
        var ct=time.Token;
        try{
            using var tls=new SslStream(c.GetStream());
            if(DuringTls is {} handshake){
                handshake.TrySetResult();
                await ContinueTls!.Task.WaitAsync(ct);
            }
            await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions{ServerCertificate=certificate,
                EnabledSslProtocols=SslProtocols.Tls12,CertificateRevocationCheckMode=X509RevocationMode.NoCheck},ct);
            for(int i=0;i<12;i++){
                var rows=(await Read(tls,ct,true)).Split("\r\n");
                string first=rows[0];
                Require(first.StartsWith("GET /",StringComparison.Ordinal)&&first.EndsWith(" HTTP/1.1",StringComparison.Ordinal));
                string nonce=first[5..^9];
                var host=rows.Single(x=>x.StartsWith("Host: ",StringComparison.OrdinalIgnoreCase))[6..];
                if(host.EndsWith(":"+NativePort,StringComparison.Ordinal))host=host.Split(':')[0];
                Require(mapped==null||mapped==host||mapped==SessionFixture.Carrier(host));
                Require(!rows.Any(x=>x.StartsWith("Proxy-Authorization:",StringComparison.OrdinalIgnoreCase)));
                Require(nonce.Length==36&&nonce.All(char.IsAsciiHexDigit)&&receipts.TryAdd(nonce,source));
                if(Waiting is {} waiting){
                    waiting.TrySetResult();
                    await Resume!.Task.WaitAsync(ct);
                }
                if(Navigate?.Invoke(nonce,host,source,Sign(nonce,host,source)) is {} location){
                    Require(SessionFixture.Kind(location.Split('/')[0])!=""&&location.Split('/') is [_,{Length:36} q]&&q.All(char.IsAsciiHexDigit));
                    var parts=location.Split('/');
                    string keep=host==parts[0]?"keep-alive":"close";
                    await Send(tls,$"HTTP/1.1 302 Found\r\nLocation: https://{parts[0]}:{NativePort}/{parts[1]}\r\nContent-Length: 0\r\nConnection: {keep}\r\n\r\n",ct);
                    if(keep=="keep-alive")continue;
                    return;
                }
                if(Redirect){
                    await Send(tls,"HTTP/1.1 302 Found\r\nLocation: https://www.bilibili.com.invalid/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",ct);
                    return;
                }
                await Send(tls,"HTTP/1.1 200 OK\r\nContent-Length: 64\r\nConnection: close\r\n\r\n"+Sign(nonce,host,source),ct);
                return;
            }
        }catch(Exception ex)when(ex is IOException or OperationCanceledException or AuthenticationException or InvalidDataException or InvalidOperationException){}
    }
    public async ValueTask DisposeAsync(){
        int port=NativePort;
        stop.Cancel();listener.Stop();await loop;
        stop.Dispose();
        string? name;
        using(var k=certificate.GetECDsaPrivateKey())name=(k as ECDsaCng)?.Key.KeyName;
        certificate.Dispose();CryptographicOperations.ZeroMemory(key);
        Require(OperatingSystem.IsWindows()&&name!=null&&!CngKey.Exists(name)&&Owner(port)==0);
    }
}
