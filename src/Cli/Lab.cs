using DshProxy.Core;
using System.Diagnostics;
using System.Security.Authentication;
using System.Security.Cryptography;
using static DshProxy.Cli.Wire;

namespace DshProxy.Cli;
internal static class Lab
{
    const string Pin="4316FF91FECEC2FCA9ACB5612D7400BA228C069FFD325B1F17F46F1D4EF7E0CD";
    static void Pass(string item)=>Console.WriteLine("PASS  "+item);
    static string LocalPath(string path){
        path=Path.GetFullPath(path);
        if(path.StartsWith(@"\\",StringComparison.Ordinal)||new DriveInfo(Path.GetPathRoot(path)!).DriveType!=DriveType.Fixed)
            throw new UnauthorizedAccessException();
        for(var here=path;here!=null;here=Path.GetDirectoryName(here))
            if(Path.Exists(here) && File.GetAttributes(here).HasFlag(FileAttributes.ReparsePoint))throw new UnauthorizedAccessException();
        return path;
    }
    static void Misroute(){
        int writes=0,lookups=0;
        foreach(int port in new[]{9090,10809,18080,8896,8764,19999,65536,33333}){
            try{Allow(port,port==33333?33334:port,()=>{lookups++;return true;});writes++;}
            catch(UnauthorizedAccessException){}
        }
        Require(writes==0 && lookups==0);
        Pass("误选端口替身 · 8 项均在归属查询、连接和写入前拒绝");
    }
    public static async Task<int> Run(Policy p){
        using var stop=new CancellationTokenSource(TimeSpan.FromSeconds(45));
        ConsoleCancelEventHandler cancel=(_,e)=>{e.Cancel=true;stop.Cancel();};
        Console.CancelKeyPress+=cancel;
        try{
            Console.WriteLine("DshProxy V2 0.16.0  |  隔离实验  |  回环合成请求  |  无真实上游");
            Misroute();
            var synthetic=p with{Rules=p.Rules.Select(r=>r.Id=="AI"?r with{Domains=["probe.invalid"]}:r).ToArray()};
            var own=Independent.Decide(synthetic,new(Host.Parse("probe.invalid:443")));
            Require(own.Exit==Route.Dedicated && Independent.SelectLab(own,false,false)==null);
            Pass($"先独立判断 {own.Code} · {own.Caption} · 双路不可用时阻断");
            var root=LocalPath(Environment.CurrentDirectory);
            var local=LocalPath(Path.Combine(AppContext.BaseDirectory,"lab-tools","mihomo.exe"));
            bool portable=File.Exists(local);
            string exe=portable?local:LocalPath(Path.Combine(root,".tools","kernel","mihomo.exe"));
            using var locked=File.OpenRead(exe);
            Require(locked.Length is >0 and <134217728 && Convert.ToHexString(SHA256.HashData(locked))==Pin);
            Pass("离线 Mihomo v1.19.29 SHA-256 核对并保持只读文件句柄");
            var dir=LocalPath(Path.Combine(portable?AppContext.BaseDirectory:root,"work","v16","lab","path-"+Guid.NewGuid().ToString("N")));
            Directory.CreateDirectory(dir);
            try{
                await using var path=new LabPath();
                using var core=new LabKernel(dir,exe);
                await core.Start(path.A,path.B,stop.Token);
                path.CorePid=core.Pid;
                Pass("配置校验 · 独立启动 · 混合与管理端口均为自有回环监听");
                await Verify(core,path,own,stop.Token);
                core.Dispose();
                // The identical stale object must refuse to write even when another valid child is running.
                using var second=new LabKernel(dir,exe);
                await second.Start(path.A,path.B,stop.Token);path.CorePid=second.Pid;
                bool refused=false;
                try{await core.Select("B",stop.Token);}catch(UnauthorizedAccessException){refused=true;}
                Require(refused);
                await second.CheckAuth(stop.Token);
                await path.VerifyNew(second,"A","新进程代次 · 旧写入口已拒绝，新实例独立认证",stop.Token);
                Require(path.Received==10 && path.Delayed==1 && path.Lost==1);
                Console.WriteLine($"统计  目标收到 {path.Received} 条，主动延时 {path.Delayed} 条，丢弃回执 {path.Lost} 条");
                second.Dispose();
                using var udp=new DatagramProbe();
                await using var via=new StaticUdpRoute(udp);
                using var sessionCore=new LabKernel(dir,exe);
                await sessionCore.Start(path.A,path.B,stop.Token,udp,via);
                via.Pid=sessionCore.Pid;
                path.CorePid=sessionCore.Pid;
                await sessionCore.CheckAuth(stop.Token);
                await LeaseExperiment.TestProvider(sessionCore,path,udp,via,stop.Token);
            }finally{
                foreach(var name in new[]{"lab.yaml","game.txt","game.txt.part","cache.db","cache.db-shm","cache.db-wal"})
                    File.Delete(Path.Combine(dir,name));
                Directory.Delete(dir,false);
            }
            Pass("三个自有内核均退出 · TCP 与 UDP 及探测套接字均释放 · 独立配置及缓存已清理");
            await LeaseExperiment.Run(stop.Token);
            return 0;
        }catch(Exception ex){
            
            var trace=new StackTrace(ex,false).GetFrames().Select(f=>f.GetMethod()?.DeclaringType)
                .Where(t=>t?.Namespace=="DshProxy.Cli").Select(t=>t!.Name).Take(4);
            Console.Error.WriteLine($"实验中止  {ex.GetType().Name} {string.Join(" / ",trace)}");
            return 1;
        }finally{Console.CancelKeyPress-=cancel;}
    }
    static async Task Verify(LabKernel core,LabPath path,Candidate own,CancellationToken ct){
        using(var substitute=Listener()){
            bool rejected=false;
            try{using var invalid=await Connect(Number(substitute),core.Pid,core.Same,ct);}
            catch(UnauthorizedAccessException){rejected=true;}
            Require(rejected && !substitute.Pending());
            Pass("同机替身进程归属不符 · 建连前拒绝");
        }
        await core.CheckAuth(ct);
        Pass("无身份读取及错误身份切换均 401 · 临时身份通过");
        bool blocked=false;
        try{
            using var denied=await core.Open(false,ct);
            await Send(denied.GetStream(),"no-route\n",ct);
            blocked=await denied.GetStream().ReadAsync(new byte[1],ct)==0;
        }catch(IOException){blocked=true;}
        Require(blocked && path.Tunnels==0 && path.Received==0);
        Pass("未授权目标被拒绝 · 两个上游和目标均未收到请求");
        var trial=new LineTrial(own);
        string Begin(bool primary)=>trial.Begin(primary,true)??throw new InvalidOperationException();
        var first=Begin(true);
        await core.Select(first,ct);
        using var old=await path.Tunnel(core,ct);
        await path.Probe(old,first,"初次选线",ct);
        Require(trial.Confirm(trial.Revision,first));
        bool wrong=false;
        try{using var bad=await path.Tunnel(core,ct,true);}
        catch(AuthenticationException){wrong=true;}
        Require(wrong && path.Received==1);
        Pass("错名 TLS 证书被拒绝 · 未传业务数据");
        // A stalls on a new tunnel. Only the short request budget is cancelled.
        using(var failed=await path.Tunnel(core,ct))
        using(var timeout=CancellationTokenSource.CreateLinkedTokenSource(ct)){
            timeout.CancelAfter(450);
            bool expired=false;
            try{await path.Probe(failed,first,"不应出现",timeout.Token,"TO");}
            catch(OperationCanceledException)when(!ct.IsCancellationRequested){expired=true;}
            Require(expired && path.Delayed==1 && path.LastDelayed==first);
        }
        Pass("主线路实际请求超时 · 标记本轮 A 不可用");
        string fallback=Begin(false);
        await core.Select(fallback,ct);
        await path.VerifyNew(core,fallback,"故障切换 · 新连接",ct);
        await path.Probe(old,first,"切换前已建连接",ct);
        Require(trial.Confirm(trial.Revision,fallback));
        // A control response alone cannot commit a change. The target drops the receipt after accepting work.
        await core.Select(Begin(true),ct);
        bool lost=false;
        using(var provisional=await path.Tunnel(core,ct)){
            try{await path.Probe(provisional,first,"不应出现",ct,"NO");}
            catch(IOException){lost=true;}
        }
        Require(lost && path.Lost==1 && path.LastLost==first);
        Pass("切回 A 的请求到达目标但回执丢失 · 拒绝提交");
        var committed=trial.Compensate(trial.Revision)??throw new InvalidDataException();
        await core.Select(committed,ct);
        await path.VerifyNew(core,committed,"补偿回滚至最近证实线路",ct);
        Require(trial.Confirm(trial.Revision,committed));
        await core.Select(Begin(true),ct);
        await path.VerifyNew(core,first,"主线路恢复并重新验收",ct);
        Require(trial.Confirm(trial.Revision,first));

        string unknown=Begin(false);
        await core.DropControlReceipt(unknown,ct);
        await Task.Delay(150,ct);
        await path.VerifyNew(core,unknown,"主动丢弃管理回复 · 独立探针确认变更确已落地",ct);
        string restore=trial.Compensate(trial.Revision)??throw new InvalidDataException();
        await core.Select(restore,ct);
        await path.VerifyNew(core,restore,"缺管理回执 · 恢复之前已提交线路",ct);
        Require(trial.Confirm(trial.Revision,restore));
    }
}
