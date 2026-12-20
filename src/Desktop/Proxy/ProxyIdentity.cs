using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using static DshProxy.Desktop.Proxy.Wire;

namespace DshProxy.Desktop.Proxy;

// Private server identity for one grant. No machine trust or certificate
// store changes. Schannel needs a key handle shared with its credential provider.
internal sealed class ProxyIdentity:IDisposable
{
    internal readonly X509Certificate2 Certificate;
    internal readonly string Pin;
    internal string PublicPem=>Certificate.ExportCertificatePem();
    internal readonly DateTimeOffset Expires;
    readonly CancellationTokenSource lifetime=new();
    internal readonly CancellationToken Stop;
    internal int Attempts,Handshakes,Data,Authenticated;
    internal ProxyIdentity(){
        Stop=lifetime.Token;
        using var key=ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request=new CertificateRequest("CN=LocalProxy",key,HashAlgorithmName.SHA256);
        var names=new SubjectAlternativeNameBuilder();
        names.AddIpAddress(IPAddress.Loopback);
        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false,false,0,true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection{new("1.3.6.1.5.5.7.3.1")},true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature,true));
        var now=DateTimeOffset.UtcNow;
        Expires=now.AddDays(30);
        using var generated=request.CreateSelfSigned(now.AddMinutes(-5),Expires);
        Pin="sha256//"+Convert.ToBase64String(SHA256.HashData(key.ExportSubjectPublicKeyInfo()));
        var pfx=generated.Export(X509ContentType.Pkcs12);
        try{Certificate=X509CertificateLoader.LoadPkcs12(pfx,null,X509KeyStorageFlags.UserKeySet);}
        finally{CryptographicOperations.ZeroMemory(pfx);}
    }
    internal void WritePublic(string file){
        var path=EngineFile.Local(file);
        if(Stop.IsCancellationRequested||!path.EndsWith(".pem",StringComparison.OrdinalIgnoreCase)||path[2..].Contains(':'))
            throw new InvalidDataException();
        using var s=new FileStream(path,FileMode.CreateNew,FileAccess.Write,FileShare.None);
        s.Write(Encoding.ASCII.GetBytes(PublicPem));
    }
    public void Dispose(){
        lifetime.Cancel();
        Certificate.Dispose();
        lifetime.Dispose();
    }
}

internal sealed partial class EntryGate
{
    async Task SecureProxy(TcpClient client,int peer,StandardGrant grant,ProxyIdentity identity,CancellationToken stopToken,CancellationToken budget){
        Interlocked.Increment(ref identity.Attempts);
        using var handshake=CancellationTokenSource.CreateLinkedTokenSource(identity.Stop,budget);
        var ct=handshake.Token;
        using var proxy=new SslStream(client.GetStream(),true);
        try{
            var window=Edge;
            bool internalPeer=window?.Grant==grant;
            bool Current()=>internalPeer?window!.Reserved(peer):Standard==grant;
            ct.ThrowIfCancellationRequested();
            Require(DateTimeOffset.UtcNow<identity.Expires&&Current());
            await proxy.AuthenticateAsServerAsync(new SslServerAuthenticationOptions{
                ServerCertificate=identity.Certificate,AllowTlsResume=false,AllowRenegotiation=false,
                EnabledSslProtocols=SslProtocols.Tls12|SslProtocols.Tls13
            },ct);
            Interlocked.Increment(ref identity.Handshakes);
            var rows=(await Read(proxy,ct,true,()=>Interlocked.Increment(ref identity.Data))).Split("\r\n");
            var auth=rows.Where(s=>s.StartsWith("Proxy-Authorization:",StringComparison.OrdinalIgnoreCase)).ToArray();
            if(!Current()||auth.Length!=1||!CryptographicOperations.FixedTimeEquals(
                Encoding.ASCII.GetBytes(auth[0][20..].Trim()),Encoding.ASCII.GetBytes("Basic "+grant.Basic))||!(internalPeer?window!.Claim(peer):grant.Bind(peer,Port))){
                await Send(proxy,"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"LocalProxy TLS\"\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",ct);
                return;
            }
            Interlocked.Increment(ref identity.Authenticated);
            // Only v2-secure is admitted here. No plaintext, ordinary or probe fallback.
            await ServeStandard(grant,rows,rows[0].Split(' '),proxy,peer,stopToken,budget);
        }catch(Exception e)when(e is IOException or AuthenticationException or CryptographicException or
            SocketException or OperationCanceledException or InvalidDataException or ObjectDisposedException or
            InvalidOperationException or UnauthorizedAccessException or ArgumentException or NotSupportedException){}
    }
}
