using DshProxy.Core;
using System.IO;
using System.Collections.Concurrent;
namespace DshProxy.Desktop.Proxy;

internal sealed record Routing(ExplicitPolicy Policy,int[] Dedicated,int Ai,int Port,Block[] Blocks,Dictionary<string,int>? Ports){
    internal AppPolicy Application {get;}=Policy.Application();
    internal string FixtureName(string name)=>Ports!=null&&Ports.ContainsKey(name)?name:SessionFixture.Carrier(name);
    internal string Map(string name)=>Ports==null?name+":443":"127.0.0.1:"+Ports[FixtureName(name)];
}
internal sealed class Meter
{
    readonly ConcurrentDictionary<int,(int Node,bool Dedicated,int Peer)> flows=new();
    int counter,failures,generalConnects,dedicatedConnects;
    long up,down;
    readonly DateTimeOffset start=DateTimeOffset.UtcNow;
    string? last;
    internal void Prefix(int count)=>Interlocked.Add(ref up,count);
    internal long Upload=>Interlocked.Read(ref up);
    internal long Download=>Interlocked.Read(ref down);
    internal int[] AuthenticatedPeers()=>flows.Values.Where(x=>x.Peer>0).Select(x=>x.Peer).ToArray();
    public int Begin(int n,bool ai,bool checking,int peer=0){
        int id=Interlocked.Increment(ref counter);
        if(!checking){if(ai)Interlocked.Increment(ref dedicatedConnects);else Interlocked.Increment(ref generalConnects);}
        flows[id]=(n,ai,checking?0:peer);return id;
    }
    public void End(int id)=>flows.TryRemove(id,out _);
    public void Error(string kind){Interlocked.Increment(ref failures);Volatile.Write(ref last,kind);}
    public async Task Pump(Stream input,Stream output,bool outgoing,CancellationToken ct,PathWindow.Exchange? evidence,EdgeCounter.Flight? flight=null){
        var b=new byte[32768];int size;
        while((size=await input.ReadAsync(b,ct))>0){
            flight?.Seen();flight=null;
            evidence?.Seen(outgoing);
            await output.WriteAsync(b.AsMemory(0,size),ct);
            if(outgoing)Interlocked.Add(ref up,size);else Interlocked.Add(ref down,size);
        }
    }
    public object Snapshot(Func<int,string?> id,int g,int ai){
        var copy=flows.Values.ToArray();
        return new{from=start,to=DateTimeOffset.UtcNow,scope="v2_connect_payload",upload=Interlocked.Read(ref up),
            download=Interlocked.Read(ref down),generalConnects=Volatile.Read(ref generalConnects),dedicatedConnects=Volatile.Read(ref dedicatedConnects),active=copy.Length,errors=failures,lastError=last,
            groups=copy.GroupBy(x=>(x.Node,x.Dedicated)).Select(t=>new{node=id(t.Key.Node),dedicated=t.Key.Dedicated,count=t.Count(),
                previous=t.Key.Node!=(t.Key.Dedicated?ai:g)}).ToArray()};
    }
}
