using DshProxy.Core;
using DshProxy.Runtime;
using System.Text;

Console.OutputEncoding = new UTF8Encoding(false);
try
{
    if(OperatingSystem.IsWindows() && (args.FirstOrDefault()=="v2" || string.Equals(Path.GetFileName(Environment.ProcessPath),"DshProxy.Mcp.exe",StringComparison.OrdinalIgnoreCase)))
        return await DshProxy.Cli.Manage.Run(args);
    string cmd = args.FirstOrDefault() ?? "demo";
    if(OperatingSystem.IsWindows()&&args is ["fetch"])return await DshProxy.Cli.AppFetch.Run();
    if(OperatingSystem.IsWindows()&&args is ["--v14-client"])return await DshProxy.Cli.AppFetch.Exercise();
    if(cmd=="pac-build")return DshProxy.Cli.PacBuild.Run(args);
    if(cmd=="game-check"){
        if(!GameProbe.TryCreate(args[1..],out var probe,out int samples)){
            Console.WriteLine(Request.Json(new {schema="game-sockets.v1",error="invalid_arguments"}));
            return 2;
        }
        using var stop=new CancellationTokenSource(TimeSpan.FromSeconds(12));
        ConsoleCancelEventHandler cancel=(_,evt)=>{evt.Cancel=true;stop.Cancel();};
        Console.CancelKeyPress+=cancel;
        try{
            for(int i=0;i<samples;i++){
                if(i>0)await Task.Delay(750,stop.Token);
                var frame=probe!.Sample();
                stop.Token.ThrowIfCancellationRequested();
                Console.WriteLine(Request.Json(frame));
            }
            return 0;
        }catch(OperationCanceledException){return 3;}
        catch(Exception){
            Console.WriteLine(Request.Json(new {schema="game-sockets.v1",error="unavailable"}));
            return 1;
        }finally{Console.CancelKeyPress-=cancel;}
    }
    var p = Samples.Load();
    Mode mode = args.Contains("--strict") ? Mode.Strict : Mode.Compatible;
    var router = new Router(p);
    switch(cmd)
    {
        case "pac-rehearsal" when args.Length==1&&OperatingSystem.IsWindows():
            return await DshProxy.Cli.PacRehearsal.Run(p);
        case "lease-loopback" when args.Length==1:
            using(var stop=new CancellationTokenSource(TimeSpan.FromSeconds(16)))
                await DshProxy.Cli.LeaseExperiment.Run(stop.Token);
            return 0;
        case "lease-fixture" when args.Length==1:
            return await DshProxy.Cli.LeaseExperiment.Producer();
        case "evidence" when args.Length==1:
            Console.WriteLine(DshProxy.Cli.OfflineEvidence.Report(p));
            break;
        case "baseline" when args.Length==1:
            Console.WriteLine(SyntheticBaseline.Csv(p));
            break;
        case "experiment" when args.Length==1:
            return await DshProxy.Cli.Lab.Run(p);
        case "explain":
            var d = router.Explain(Samples.Resolve(args.ElementAtOrDefault(1) ?? "codex"),
                args.Contains("--phone") ? Entry.Phone : args.Contains("--explicit") ? Entry.Explicit : Entry.Desktop,mode,
                args.Contains("--local-down") ? Failure.Local : args.Contains("--upstream-down") ? Failure.Upstream : Failure.None,
                args.Contains("--aria2"));
            Console.WriteLine(d.Explain());
            return d.Input == HostKind.Invalid ? 2 : 0;
        case "observe":
            if(args.Contains("--adapters")){Console.WriteLine(LocalObservation.Read());break;}
            int count=1;
            if(args.Length>1 && (!int.TryParse(args[1],out count)||count is <1 or >60))return 2;
            using(var token=new CancellationTokenSource())
            using(var monitor=new ReadOnlyMonitor(p))
            {
                Console.CancelKeyPress+=(_,e)=>{e.Cancel=true;token.Cancel();};
                int errors=0;
                for(int i=0;i<count;i++){
                    if(i!=0)await Task.Delay(TimeSpan.FromSeconds(ReadOnlyMonitor.Interval(false,errors)),token.Token);
                    var frame=await monitor.Sample(token.Token);
                    errors=frame.Ok?0:errors+1;
                    Console.WriteLine(frame.Summary());
                    if(args.Contains("--inventory")&&frame.Snapshot is {} snap)
                        foreach(var line in snap.Additional)Console.WriteLine($"#{line.Position} {line.Type} {line.Purpose} {(line.Verified?"已核对":"待核")} {line.Handling}");
                }
                if(errors>0)return 4;
            }
            break;
        case "drill":
            Console.WriteLine(Drill.Run(p));
            break;
        case "diagnose":
            Console.WriteLine("仅演示计时。真实网络、DNS、客户端缓存、实际出口均未知。");
            Console.WriteLine(Samples.Example().Export());
            break;
        case "replay":
            Console.WriteLine(new Replay().Run());
            break;
        case "demo":
        case "generate":
            var run = Path.Combine(AppContext.BaseDirectory,"preview",Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(run);
            foreach (var m in Enum.GetValues<Mode>())
            {
                var bundle = Bundle.Build(p,m);
                bundle.Verify(p);
                string root = Path.Combine(run,m.ToString());
                Directory.CreateDirectory(root);
                foreach (var file in bundle.Files()) File.WriteAllText(Path.Combine(root,file.Key),file.Value);
                File.WriteAllText(Path.Combine(root,"isolated.yaml"),Compiler.Kernel(p,m,true));
                File.WriteAllText(Path.Combine(root,"version.txt"),bundle.Version);
            }
            var cells = Comparison.Check(p);
            var explicitRows=Comparison.Explicit(p);
            File.WriteAllText(Path.Combine(run,"explicit.csv"),explicitRows,Encoding.UTF8);
            File.WriteAllText(Path.Combine(run,"matrix.csv"),Comparison.Csv(cells),Encoding.UTF8);
            File.WriteAllText(Path.Combine(run,"report.md"),Comparison.Summary(cells),Encoding.UTF8);
            File.WriteAllText(Path.Combine(run,"sessions.txt"),new Replay().Run(),Encoding.UTF8);
            if(cmd=="demo")
            {
                Console.WriteLine(router.Explain("api.openai.com").Explain());
                Console.WriteLine(router.Explain("store.steampowered.com",mode:mode,failure:Failure.Upstream).Explain());
                Console.WriteLine(new Replay().Run());
                foreach(var g in cells.GroupBy(c=>c.Category)) Console.WriteLine($"{g.Key}  {g.Count()}");
            }
            Console.WriteLine(run);
            return cells.Any(c=>c.Category=="未解释偏差") || explicitRows.Contains("未解释偏差") ? 3 : 0;
        default:
            Console.WriteLine("baseline | evidence | experiment | pac-build --port N --json [--overlay-stdin] | pac-rehearsal | lease-loopback | game-check --pid PID[:UTC_TICKS] [--entry PORT:PID:UTC_TICKS] [--samples 1..5] | demo | generate | replay | diagnose | observe [1-60] [--inventory] | drill | explain <主机或别名> [--strict] [--phone|--explicit [--aria2]] [--local-down|--upstream-down]");
            return 2;
    }
    return 0;
}
catch(Exception e)
{
    Console.Error.WriteLine("预览中止，未更改系统。"+e.GetType().Name);
    return 1;
}
