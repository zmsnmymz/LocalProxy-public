using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Security.Cryptography;
using DshProxy.Core;
using static DshProxy.Cli.Wire;

namespace DshProxy.Cli;

// Producer exits with no withdrawal. The recipient must expire the offered evidence on its own clock.
internal sealed partial class LeaseExperiment:IClock
{
    const string Endpoint="192.0.2.42:41500";
    sealed record Message(Observation Frame,long Issued,string Round);
    readonly long issued;
    long ElapsedMs=>Stopwatch.GetElapsedTime(issued).Ticks/TimeSpan.TicksPerMillisecond;
    public long Seconds=>ElapsedMs/1000;
    LeaseExperiment(Message packet,string round,long began){
        Require(packet.Round==round&&packet.Issued>=began&&packet.Issued<=Stopwatch.GetTimestamp());
        // Start the five-second budget before the request leaves, never at deserialization.
        issued=began;
        Require(issued>0 && issued<=Stopwatch.GetTimestamp() && ElapsedMs<2000 &&
            packet.Frame is {At:0, State:UuState.Active, Game:"WT", Node:"Alpha", Gen:7, Verified:true,
                Correlated:true, Relays:[Endpoint]});
    }
    // One preallocated synthetic sample per owned child. A cached reply cannot start a new round.
    static async Task<(LeaseExperiment Clock,Observation Frame)> Acquire(Process p,CancellationToken ct){
        var round=Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
        var began=Stopwatch.GetTimestamp();
        var frame=new Observation(0,UuState.Active,"WT","Alpha",7,true,true,[Endpoint]);
        await p.StandardInput.WriteLineAsync(round.AsMemory(),ct);
        var raw=await p.StandardOutput.ReadLineAsync(ct).AsTask().WaitAsync(TimeSpan.FromSeconds(4),ct);
        var packet=JsonSerializer.Deserialize<Message>(raw??"")??throw new InvalidDataException();
        return (new LeaseExperiment(packet,round,began),frame);
    }
    public static async Task<int> Producer(){
        if(!Console.IsInputRedirected||!Console.IsOutputRedirected)return 2;
        var round=await Console.In.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(4));
        if(round is not {Length:32}||!round.All(char.IsAsciiHexDigit))return 2;
        var signal=new Observation(0,UuState.Active,"WT","Alpha",7,true,true,[Endpoint]);
        Console.WriteLine(JsonSerializer.Serialize(new Message(signal,Stopwatch.GetTimestamp(),round)));
        return await Console.In.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(12))=="exit"?23:2;
    }
    public static async Task Run(CancellationToken ct){
        var app=Environment.ProcessPath!;
        var si=new ProcessStartInfo(app){UseShellExecute=false,CreateNoWindow=true,RedirectStandardOutput=true,RedirectStandardInput=true};
        if(Path.GetFileName(app).Equals("dotnet.exe",StringComparison.OrdinalIgnoreCase))
            si.ArgumentList.Add(typeof(LeaseExperiment).Assembly.Location);
        si.ArgumentList.Add("lease-fixture");
        // This helper reads only the embedded synthetic sample. No inherited proxy credentials.
        si.Environment.Clear();
        foreach(string name in new[]{"SystemRoot","WINDIR","SystemDrive"})
            si.Environment[name]=Environment.GetEnvironmentVariable(name);
        using var p=Process.Start(si)??throw new InvalidOperationException();
        try{
            await MeasureIndependentReceiver(p,ct);
        }finally{
            // The only input is this harness' pipe. Close it even on cancellation before the first grant.
            if(!p.HasExited){
                p.StandardInput.Close();
                await p.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(15));
            }
        }
    }
    // The only route is a fixed synthetic relay label mapped to a socket owned by this
    // invocation. This is a bounded experiment, never an entry point for real traffic.
    static IPEndPoint Bound(UdpClient c){
        var ep=(IPEndPoint)c.Client.LocalEndPoint!;
        Require(IPAddress.Loopback.Equals(ep.Address)&&ep.Port>=20000);
        return ep;
    }
    static UdpClient Local()=>new(new IPEndPoint(IPAddress.Loopback,0));

    static async Task MeasureTraffic(IClock clock,Lease lease,LeaseReceiver receiver,Process? producer,CancellationToken ct)
    {
        using var gate=Local();
        using var sink=Local();
        using var held=Local();
        using var fresh=Local();
        Require(Bound(held).Port!=Bound(fresh).Port);
        int inputs=0,delivered=0;
        var flow=new GameFlow(lease.Identity,7,"WT",true,Entry.Explicit,Endpoint);
        async Task<bool> Datagram(UdpClient sender, GameFlow query){
            var challenge=RandomNumberGenerator.GetBytes(16);
            await sender.SendAsync(challenge,Bound(gate),ct);
            var got=await gate.ReceiveAsync(ct).AsTask().WaitAsync(TimeSpan.FromSeconds(1),ct);
            Require(got.RemoteEndPoint.Equals(Bound(sender))&&got.Buffer.SequenceEqual(challenge));
            inputs++;
            bool pass=GameScope.Propose(lease,clock.Seconds,query)&&
                receiver.WouldMatch(query.Identity,query.Game,query.Entry,query.Endpoint);
            if(pass)await gate.SendAsync(got.Buffer,Bound(sink),ct);
            using var timeout=CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(pass?1000:150);
            try{
                var arrived=await sink.ReceiveAsync(timeout.Token);
                Require(pass&&arrived.RemoteEndPoint.Equals(Bound(gate))&&arrived.Buffer.SequenceEqual(challenge));
                delivered++;
                return true;
            }catch(OperationCanceledException) when(!pass&&!ct.IsCancellationRequested&&timeout.IsCancellationRequested){
                return false;
            }
        }
        Require(await Datagram(held,flow));
        Require(!await Datagram(held,flow with {Destination="chatgpt.com"}));
        Require(await Datagram(held,flow));
        if(producer==null){
            receiver.Revoke();
        }else{
            var timer=(LeaseExperiment)clock;
            await producer.StandardInput.WriteLineAsync("exit");
            await producer.WaitForExitAsync(ct).WaitAsync(TimeSpan.FromSeconds(4),ct);
            var exit=timer.ElapsedMs;
            Require(producer.ExitCode==23 && await Datagram(held,flow));
            long wait=4600-timer.ElapsedMs;
            Require(wait>0);
            await Task.Delay((int)wait,ct);
            Require(await Datagram(held,flow));
            var last=timer.ElapsedMs;
            await Task.Delay((int)Math.Max(0,5030-last),ct);
            var after=timer.ElapsedMs;
            Require(after>=5000 && !receiver.WouldMatch(lease.Identity,"WT",Entry.Explicit,Endpoint));
            Console.WriteLine($"PASS  子进程退出 {exit} ms · 末次成功回执 {last} ms · 到期后检查拒绝 {after} ms · 起点为请求前采集");
        }
        int before=delivered;
        Require(!await Datagram(held,flow));
        Require(!await Datagram(fresh,flow));
        Require(!receiver.Offer(lease)&&!await Datagram(fresh,flow));
        Require(delivered==before && sink.Available==0);
        Console.WriteLine($"PASS  合成 UDP 回环 · {(producer==null?"显式撤销":"失联到期")} · 入口 {inputs} · 目标收到 {delivered} · 受保护域 0/1 · 失效后原端口 0/1 新端口 0/1 重放 0/1 · 拒绝各观测 150 ms");
    }
    sealed class RevokeClock : IClock
    {
        readonly long began=Stopwatch.GetTimestamp();
        public long Seconds=>(long)Stopwatch.GetElapsedTime(began).TotalSeconds;
    }
    static async Task MeasureIndependentReceiver(Process p,CancellationToken ct){
        var (clock,signal)=await Acquire(p,ct);
        var receiver=new LeaseReceiver(clock);
        var lease=new Sessions(clock).Observe(signal);
        Require(receiver.Offer(lease));
        await MeasureTraffic(clock,lease,receiver,p,ct);
        var immediate=new RevokeClock();
        var rx=new LeaseReceiver(immediate);
        var initial=new Sessions(immediate).Observe(new(0,UuState.Active,"WT","Alpha",7,true,true,[Endpoint]));
        Require(rx.Offer(initial));
        await MeasureTraffic(immediate,initial,rx,null,ct);
        Console.WriteLine("边界  仅验证逐包检查的用户态回环。文件规则没有独立过期保证，真实动态放行继续关闭。");
    }
}
