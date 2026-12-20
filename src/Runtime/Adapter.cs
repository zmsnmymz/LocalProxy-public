using DshProxy.Core;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Security.Cryptography.X509Certificates;

namespace DshProxy.Runtime;

public static class LocalObservation
{
    // Opt-in, no sockets or hostname resolution. Do not expose adapter identities or addresses.
    public static string Read() => Capture().Text;
    public static (bool HasActiveAdapter,string Text) Capture()
    {
        try
        {
            var active=NetworkInterface.GetAllNetworkInterfaces().Where(n =>
                n.OperationalStatus==OperationalStatus.Up && n.NetworkInterfaceType!=NetworkInterfaceType.Loopback)
                .Select(n=>n.GetIPProperties()).ToArray();
            bool Has(AddressFamily f) => active.Any(x=>x.UnicastAddresses.Any(ip=>ip.Address.AddressFamily==f));
            string Yes(bool value) => value ? "有" : "未见";
            return (active.Length>0,$"本机只读快照   活动接口 {active.Length}   IPv4 {Yes(Has(AddressFamily.InterNetwork))}   IPv6 {Yes(Has(AddressFamily.InterNetworkV6))}   已配置 DNS {Yes(active.Any(x=>x.DnsAddresses.Count>0))}\n" +
                "未访问目标。联网能力、实际解析者、代理出口与 UU 接管均未知。");
        }
        catch(Exception e) when(e is NetworkInformationException or PlatformNotSupportedException or UnauthorizedAccessException)
        { return (false,"只读获取失败，网络状态未知"); }
    }
}

public sealed class Coordinator : IDisposable
{
    readonly FileStream owner;
    readonly string paused;
    public Lifecycle Status { get; private set; }
    public Coordinator(string directory)
    {
        Directory.CreateDirectory(directory);
        owner=new FileStream(Path.Combine(directory,"owner.lock"),FileMode.OpenOrCreate,FileAccess.ReadWrite,FileShare.None);
        paused=Path.Combine(directory,"pause.intent");
        Status=File.Exists(paused) ? new(RunState.Pausing,Issue.PauseFailed) : new();
    }
    public void Check(long now,Probe sample) => Status=Status.Check(now,sample);
    public void Pause(Identity expected,Identity observed,bool acknowledged)
    {
        using(var intent=new FileStream(paused,FileMode.Create,FileAccess.Write,FileShare.None))
        { intent.WriteByte(1); intent.Flush(true); }
        Status=expected.Matches(observed) && acknowledged ? new(RunState.Paused) : new(RunState.Pausing,Issue.PauseFailed);
    }
    public void Resume(bool userEnabled)
    {
        if(!userEnabled) return;
        File.Delete(paused);
        Status=new();
    }
    public void Dispose() { Status=Status.Exit(); owner.Dispose(); }
}

public sealed record SecretRef(string Name, long Generation);
public sealed class SyntheticGate
{
    readonly Dictionary<string,(long Generation,byte[] Digest)> keys=[];
    readonly object sync=new();
    public SecretRef Rotate(string scope,ReadOnlySpan<byte> testValue)
    {
        if(testValue.Length<24) throw new ArgumentException("模拟口令太短");
        lock(sync)
        {
            var digest=SHA256.HashData(testValue);
            long next=checked(keys.GetValueOrDefault(scope).Generation+1);
            if(keys.TryGetValue(scope,out var previous))CryptographicOperations.ZeroMemory(previous.Digest);
            keys[scope]=(next,digest);
            return new(scope,next);
        }
    }
    public bool Accept(SecretRef reference,string scope,ReadOnlySpan<byte> proof)
    {
        lock(sync)
        {
            if(reference.Name!=scope || !keys.TryGetValue(scope,out var key) || key.Generation!=reference.Generation)return false;
            Span<byte> hash=stackalloc byte[32];
            try{SHA256.HashData(proof,hash);return CryptographicOperations.FixedTimeEquals(key.Digest,hash);}
            finally{CryptographicOperations.ZeroMemory(hash);}
        }
    }
}

public static class OfflineTrust
{
    // Only the supplied synthetic CA is trusted. No AIA, CRL or OS certificate-store writes.
    public static Trust Inspect(string name, X509Certificate2 leaf, X509Certificate2 root, DateTimeOffset clock)
    {
        using var chain=new X509Chain();
        var policy=chain.ChainPolicy;
        policy.TrustMode=X509ChainTrustMode.CustomRootTrust;
        policy.CustomTrustStore.Add(root);
        policy.RevocationMode=X509RevocationMode.NoCheck;
        policy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1"));
        policy.DisableCertificateDownloads=true;
        policy.VerificationTime=clock.UtcDateTime;
        return new(name,chain.Build(leaf),leaf.MatchesHostname(name,false,false),
            clock>=leaf.NotBefore.ToUniversalTime() && clock<=leaf.NotAfter.ToUniversalTime());
    }
}
