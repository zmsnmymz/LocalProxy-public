using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using static DshProxy.Cli.Wire;

namespace DshProxy.Cli;

// A single-destination SOCKS5 UDP relay in the test process. Never resolves or dials a packet-supplied address.
// One ephemeral relay per association so an old mapping can be distinguished from a new one.
internal sealed class StaticUdpRoute : IAsyncDisposable
{
    readonly TcpListener listener=Listener();
    readonly CancellationTokenSource stop=new();
    readonly List<Task> tasks=[];
    readonly List<int> ports=[];
    readonly Task loop;
    readonly DatagramProbe probe;
    public int Port=>Number(listener);
    public volatile int Pid;
    internal StaticUdpRoute(DatagramProbe target){
        probe=target;
        loop=Accept(stop.Token);
    }
    async Task Accept(CancellationToken ct){
        try{
            while(true){
                var socket=await listener.AcceptTcpClientAsync(ct);
                if(tasks.Count>=40){socket.Dispose();continue;}
                tasks.Add(Handle(socket,ct));
            }
        }catch(Exception)when(ct.IsCancellationRequested){}
    }
    async Task Handle(TcpClient socket,CancellationToken ct){
        using(socket){
            var peer=(IPEndPoint)socket.Client.RemoteEndPoint!;
            if(Pid<=0 || peer.Port<20000 || !peer.Address.Equals(IPAddress.Loopback) || Owner(peer.Port,Port)!=Pid)return;
            var s=socket.GetStream();
            try{
                byte[] hello=new byte[2];
                await s.ReadExactlyAsync(hello,ct);
                Require(hello[0]==5 && hello[1] is >0 and <9);
                byte[] methods=new byte[hello[1]];
                await s.ReadExactlyAsync(methods,ct);
                Require(methods.Contains((byte)0));
                await s.WriteAsync(new byte[]{5,0},ct);
                byte[] associate=new byte[10];
                await s.ReadExactlyAsync(associate,ct);
                Require(associate.SequenceEqual(new byte[]{5,3,0,1,0,0,0,0,0,0}));
                using var route=DatagramProbe.Bind();
                int port=((IPEndPoint)route.Client.LocalEndPoint!).Port;
                lock(ports)ports.Add(port);
                await s.WriteAsync(new byte[]{5,0,0,1,127,0,0,1,(byte)(port>>8),(byte)port},ct);
                while(!ct.IsCancellationRequested){
                    var packet=await route.ReceiveAsync(ct);
                    var source=packet.RemoteEndPoint;
                    if(!source.Address.Equals(IPAddress.Loopback) || source.Port<20000 ||
                       DatagramProbe.UdpOwner(source.Port)!=Pid || packet.Buffer.Length!=34 ||
                       !packet.Buffer.AsSpan(0,10).SequenceEqual(probe.Header))continue;
                    byte[] nonce=packet.Buffer[10..];
                    if(!probe.CurrentNonce(nonce))continue;
                    var target=new IPEndPoint(IPAddress.Loopback,probe.TargetPort);
                    await route.SendAsync(nonce,target,ct);
                    var result=await route.ReceiveAsync(ct);
                    Require(result.RemoteEndPoint.Equals(target) && result.Buffer.Length==57);
                    await route.SendAsync(new byte[]{0,0,0,1,127,0,0,1,(byte)(target.Port>>8),(byte)target.Port}
                        .Concat(result.Buffer).ToArray(),source,ct);
                }
            }catch(Exception)when(ct.IsCancellationRequested){}
        }
    }
    public bool Owns(int port){lock(ports)return ports.Contains(port);}
    public async ValueTask DisposeAsync(){
        int ep=Port;
        stop.Cancel();listener.Stop();
        await loop;await Task.WhenAll(tasks);
        stop.Dispose();
        Require(Owner(ep)==0 && ports.All(n=>DatagramProbe.UdpOwner(n)==0));
    }
}
