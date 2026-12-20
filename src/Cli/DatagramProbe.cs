using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using static DshProxy.Cli.Wire;

namespace DshProxy.Cli;

// Only packets to this process' held echo socket can match the direct rule.
// No user-supplied address, payload or port. The receiver checks source PID and nonce.
internal sealed class DatagramProbe : IDisposable
{
    readonly UdpClient target = Bind();
    readonly UdpClient established = Bind();
    readonly List<UdpClient> fresh = [];
    public int TargetPort => End(target).Port;
    static IPEndPoint End(UdpClient s) => (IPEndPoint)s.Client.LocalEndPoint!;
    internal static UdpClient Bind()
    {
        var s = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        Require(End(s).Port >= 20000);
        return s;
    }

    [DllImport("iphlpapi.dll")]
    static extern uint GetExtendedUdpTable(byte[]? buf, ref int size, bool sort, int family, int kind, uint reserved);
    internal static int UdpOwner(int port,bool listener=false)
    {
        Require(port >= 20000);
        int size = 0;
        Require(GetExtendedUdpTable(null, ref size, false, 2, 1, 0) == 122);
        for(int attempt=0; attempt<3 && size is >=4 and <16777216; attempt++){
            var b = new byte[size+=2048];
            var rc = GetExtendedUdpTable(b, ref size, false, 2, 1, 0);
            if(rc==122) continue;
            int n = BitConverter.ToInt32(b);
            Require(rc==0 && n>=0 && n<=(size-4)/12);
            int pid=0;
            for(int i=0;i<n;i++){
                var row=b.AsSpan(4+12*i,12);
                if(BinaryPrimitives.ReadUInt16BigEndian(row[4..])!=port)continue;
                uint address=BitConverter.ToUInt32(row);
                if(pid!=0 || (address!=0x0100007f && (listener || address!=0)))return -1;
                pid=BitConverter.ToInt32(row[8..]);
            }
            return pid;
        }
        throw new InvalidDataException();
    }

    readonly byte[] key=RandomNumberGenerator.GetBytes(32);
    volatile byte[] challenge=[];
    public byte[] Header=>[0,0,0,1,127,0,0,1,(byte)(TargetPort>>8),(byte)TargetPort];
    public bool CurrentNonce(byte[] n)=>CryptographicOperations.FixedTimeEquals(n,challenge);
    readonly Dictionary<int,int> sourceAliases=[];
    // Nonce and path tag originate at the target, not in the policy engine. Every miss aborts the run.
    public async Task<string> Probe(LabKernel core, StaticUdpRoute via, bool reuse, CancellationToken ct)
    {
        int port=core.UdpPort();
        var client=reuse ? established : Bind();
        if(!reuse)fresh.Add(client);
        var destination=new IPEndPoint(IPAddress.Loopback,port);
        byte[] nonce=RandomNumberGenerator.GetBytes(24);
        challenge=nonce;
        byte[] packet=[..Header,..nonce];
        using var limit=CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(1900);
        await client.SendAsync(packet,destination,limit.Token);
        var got=await target.ReceiveAsync(limit.Token);
        var upstream=got.RemoteEndPoint;
        Require(upstream.Address.Equals(IPAddress.Loopback) && got.Buffer.SequenceEqual(nonce) && core.Same());
        int pid=UdpOwner(upstream.Port);
        char tag=pid==core.Pid?'B':pid==Environment.ProcessId && via.Owns(upstream.Port)?'A':'?';
        Require(tag!='?');
        byte[] ack=[(byte)tag,..nonce];
        byte[] signature=HMACSHA256.HashData(key,ack);
        await target.SendAsync(new byte[]{(byte)tag}.Concat(nonce).Concat(signature).ToArray(),upstream,limit.Token);
        var reply=await client.ReceiveAsync(limit.Token);
        challenge=[];
        Require(reply.RemoteEndPoint.Equals(destination) && reply.Buffer.Length==67 &&
            reply.Buffer.AsSpan(0,10).SequenceEqual(Header) && reply.Buffer.AsSpan(10,25).SequenceEqual(ack) &&
            CryptographicOperations.FixedTimeEquals(reply.Buffer.AsSpan(35),HMACSHA256.HashData(key,ack)) && core.Same());
        sourceAliases.TryAdd(upstream.Port,sourceAliases.Count+1);
        int flow=reuse?0:fresh.Count;
        return $"{tag} 流 U{flow} 目标侧源 S{sourceAliases[upstream.Port]} HMAC {Convert.ToHexString(signature)[..12]}";
    }

    public void Dispose(){
        int[] all=[TargetPort,End(established).Port,..fresh.Select(s=>End(s).Port)];
        foreach(var socket in fresh)socket.Dispose();
        established.Dispose();target.Dispose();CryptographicOperations.ZeroMemory(key);
        Require(all.All(p=>UdpOwner(p)==0));
    }
}
