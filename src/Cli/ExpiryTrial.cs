using System.Diagnostics;
using DshProxy.Core;
using static DshProxy.Cli.Wire;
namespace DshProxy.Cli;

internal sealed partial class LeaseExperiment
{
    // The child is the sole source of a refresh. This harness bridges that one frame
    // to a file provider once, then only observes until the separate cleanup step.
    public static async Task TestProvider(LabKernel core,LabPath path,DatagramProbe udp,StaticUdpRoute via,CancellationToken ct)
    {
        Console.WriteLine("V04  固定合成游戏目标 · 静态 A / 临时 B · 仅回环 · 内核代次 #3");
        await path.VerifyNew(core,"A","v0 静态对照",ct);
        string baseline=await udp.Probe(core,via,false,ct);
        Require(baseline.StartsWith("A ",StringComparison.Ordinal));
        Console.WriteLine($"V04  授权前 v0 静态 UDP {baseline}");
        var info=new ProcessStartInfo(Environment.ProcessPath!){
            UseShellExecute=false,CreateNoWindow=true,RedirectStandardInput=true,RedirectStandardOutput=true
        };
        if(Path.GetFileName(info.FileName).Equals("dotnet.exe",StringComparison.OrdinalIgnoreCase))
            info.ArgumentList.Add(typeof(LeaseExperiment).Assembly.Location);
        info.ArgumentList.Add("lease-fixture");
        info.Environment.Clear();
        foreach(string name in new[]{"SystemRoot","WINDIR","SystemDrive"})
            info.Environment[name]=Environment.GetEnvironmentVariable(name);
        using var producer=Process.Start(info)??throw new InvalidOperationException();
        try{
            long born=producer.StartTime.ToUniversalTime().Ticks;
            var (clock,frame)=await Acquire(producer,ct);
            var receiver=new LeaseReceiver(clock);
            var lease=new Sessions(clock).Observe(frame);
            Require(receiver.Offer(lease) && receiver.WouldMatch(lease.Identity,"WT",Entry.Explicit,Endpoint));
            long Now()=>clock.ElapsedMs;
            void Log(string s)=>Console.WriteLine($"V04  {Now(),5} ms  {s}");
            Log($"v1 {lease.Identity}  采集起点 t=0 ms，截止 t=5000 ms，管理子进程 #7 单调时钟，未续期");
            await core.ApplyFixture(true,ct);
            using var held=await path.Tunnel(core,ct);
            async Task<(string tcp,string datagram)> Pair(string phase,bool retained,string? requirePath=null){
                Require(core.Same());
                using var fresh=retained?null:await path.Tunnel(core,ct);
                var tcp=await path.Probe(fresh??held,null,"",ct);
                Log($"{phase} {(retained?"旧":"新")} TCP {tcp}");
                var datagram=await udp.Probe(core,via,retained,ct);
                Log($"{phase} {(retained?"旧":"新")} UDP {datagram}");
                Require(core.Same() && (requirePath==null || (tcp[..1]==requirePath && datagram[..1]==requirePath)));
                return (tcp[..1],datagram[..1]);
            }
            await Pair("v1 生效",true,"B");
            await Pair("v1 生效对照",false,"B");
            Require(!producer.HasExited && producer.StartTime.ToUniversalTime().Ticks==born &&
                string.Equals(producer.MainModule?.FileName,Environment.ProcessPath,StringComparison.OrdinalIgnoreCase));
            producer.Kill();
            await producer.WaitForExitAsync(ct);
            Require(producer.ExitCode!=0 && Now()<4000 && core.Same());
            Log("管理子进程非零退出，无撤销，内核 #3 存活");
            long previous=Now();
            bool tcpRemains=false,udpRemains=false;
            foreach(int t in new[]{4200,4800,5050,5650,6350}){
                var delay=t-Now();
                if(delay>0)await Task.Delay((int)delay,ct);
                Require(core.Same());
                long before=Now();
                bool permit=receiver.WouldMatch(lease.Identity,"WT",Entry.Explicit,Endpoint);
                long stamp=Now();
                Log($"#3 v1 接收端 {(permit?"允许":"拒绝")} 间隔 {stamp-previous} ms");
                previous=stamp;
                Require(permit?before<5000:stamp>=5000);
                var flows=await Pair("v1",false);
                if(!permit){tcpRemains|=flows.tcp=="B";udpRemains|=flows.datagram=="B";}
            }
            Require(!receiver.Offer(lease));
            Log("接收端拒绝旧授权重放");
            await Pair("v1 超期",true);
            Console.WriteLine($"LIMIT  截止后新流仍命中例外 TCP={tcpRemains} UDP={udpRemains}，限本次文件型规则。真实发布关闭。");
            Log("开始显式清理，非自动到期");
            await core.ApplyFixture(false,ct);
            await Pair("v2 显式清除",false,"A");
            await Pair("v2 显式清除",true);
            var residual=8200-Now();
            if(residual>0)await Task.Delay((int)residual,ct);
            await Pair("v2 复核",false,"A");
            await Pair("v2 复核",true);
            Log("结束测量，#3 仍在运行。末次回执仅给出存续下界。");
        }finally{
            if(!producer.HasExited){
                producer.StandardInput.Close();
                await producer.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(15));
            }
        }
    }
}
