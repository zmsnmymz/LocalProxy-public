using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using DshProxy.Core;
using Coordinator=DshProxy.Desktop.Proxy.Coordinator;
using DshProxy.Desktop.Proxy;
using static DshProxy.Desktop.Proxy.Wire;

namespace DshProxy.Desktop;
public partial class Shell
{
    static string Value(JsonElement element,string key)=>element.GetProperty(key).GetString()!;
    static JsonElement Body(JsonElement e)=>e.GetProperty("data");
    static void Code(JsonElement e,string code){if(Value(e,"code")!=code)throw new InvalidDataException(code);}
    async Task<string> PreviewAction(string action,params string[] extra){
        var r=await Cli(["plan","--version",manager.Version.ToString(),"--action",action,..extra]);
        Code(r,"preview");return Value(Body(r),"plan");
    }
    Task<string> SwitchPlan(string line)=>PreviewAction("select","--group","general","--node",line);
    async Task<JsonElement> Commit(string plan,string operation,string method="apply"){
        Require(manager.Approve(plan,"cli"));
        return await Cli(method,"--plan",plan,"--requestId",operation);
    }
    void Picture(string id){
        WaitForPaint();SaveScreen("v06-"+id,VisualTreeHelper.GetDpi(Root));
    }
    async Task ManagedSuite(string scenario="suite"){
        Note("0.21.0 | isolated Windows WPF / signed loopback receipts | no real data");
        Require(manager.Lab&&manager.Store!.State=="ok"&&manager.Version==0&&manager.Records.Count==0);
        Note($"BEGIN {scenario} empty version=0 nodes=0 instance={manager.Instance}");
        bool all=scenario=="suite";
        using var station=new LoopStation();
        station.Multi();
        foreach(var n in new[]{"G1","G2","AI1"})await station.Add(n,"",reviewToken);
        station.Begin();link.Station=station;link.Trace=Note;
        if(all)await NativeRules(station);
        var rows=station.Lines.Select(x=>Coordinator.New(x.Node,x.Label=="AI1",true,x.Label)).ToList();
        Require(manager.Edit(rows,"G1","AI1",0));
        Code(await Cli("status"),"ok");
        var m=Body(await Cli("metrics"));Require(m.GetProperty("traffic").ValueKind==JsonValueKind.Null);
        Nav.SelectedIndex=0;WaitForPaint();Press(Power);
        await Eventually(()=>manager.LastOperation!=null&&!manager.Busy);
        Require(link.Current==0&&link.Dedicated==2&&link.Gateway!.AiOpen&&link.Gateway.Open);
        var initial=manager.Version;
        var gate=link.Gateway!;
        var pid=link.Core!.OwnerProcess.Pid;
        using var mcp=await Bridge();
        try{
            int before=station.Hits;
            var a=await Tool(mcp,"status",new{});
            var b=await Cli("status");
            Require(Value(a,"instance")==manager.Instance&&Value(b,"instance")==manager.Instance&&
                Value(Body(a),"general")=="G1"&&Value(Body(b),"dedicated")=="AI1"&&station.Hits==before);
            Code(await Tool(mcp,"get_metrics",new{}),"ok");
            Code(await Tool(mcp,"list_nodes",new{}),"ok");
            Code(await Tool(mcp,"status",new{path="invalid"}),"invalid");
            async Task<string> RequestOn(int index,string host=ExplicitPolicy.Ordinary){
                var receipt=await station.Separate(gate,index,reviewToken,host);
                Note("receipt "+host+" "+receipt);return receipt;
            }
            Require(manager.Version==1&&link.Current==0&&link.Dedicated==2);
            if(all||scenario is "s01" or "s03"){
                await RequestOn(0);await RequestOn(2,ExplicitPolicy.Private);
                Note("PASS S01 same instance, config, running kernel, two independent clients, zero read-side hits");
            }
            if(scenario=="s01")return;
            if(scenario=="s06"){
                await manager.Disconnect();
                await DedicatedCases(station,false);
                return;
            }
            using var held=await gate.Probe(reviewToken);
            if(all||scenario is "s03" or "s10")Note("held before "+await station.Exchange(held,0,reviewToken));
            if(all||scenario=="s02"){
                before=station.Hits;
                var plan=await SwitchPlan("G2");
                Code(await Tool(mcp,"apply_changes",new{plan,requestId="deny0"}),"denied");
                Require(station.Hits==before&&manager.Version==initial&&link.Ready==0);
                Require(manager.Approve(plan,"cli",0));
                Code(await Cli("apply","--plan",plan,"--requestId","expired"),"expired");
                Require(manager.Approve(plan,"cli"));manager.Revoke();
                Require(!manager.Permitted);
                Code(await Cli("apply","--plan",plan,"--requestId","revoked"),"unknown_plan");
                Note("PASS S02 unapproved, expired and revoked, read-only preview");
            }
            if(all||scenario=="s03"){
                var plan=await SwitchPlan("G2");
                Nav.SelectedIndex=5;Picture("approve");
                Press(TestControl<Button>(Extra,"ApproveMcp"));await Eventually(()=>manager.Permitted);
                Code(await Cli("apply","--plan",plan,"--requestId","wrong-client"),"denied");
                using(var other=await Bridge()){
                    Code(await Tool(other,"apply_changes",new{plan,requestId="wrong-bridge"}),"denied");await EndBridge(other);
                }
                link.InFlight=new(TaskCreationOptions.RunContinuationsAsynchronously);link.Continue=new(TaskCreationOptions.RunContinuationsAsynchronously);
                var applying=Tool(mcp,"apply_changes",new{plan,requestId="web1"});
                await link.InFlight.Task.WaitAsync(reviewToken);
                Require(!gate.Open&&gate.AiOpen);
                Note("during switch AI="+await RequestOn(2,ExplicitPolicy.Private));
                Code(await Cli("operation","--operation","web1"),"running");
                link.Continue.TrySetResult();
                Code(await applying,"committed");link.InFlight=null;link.Continue=null;
                Require(link.Core.OwnerProcess.Pid==pid&&link.Gateway==gate&&link.Current==1&&link.Dedicated==2&&manager.Version==initial+1);
                await RequestOn(1);await RequestOn(2,ExplicitPolicy.Private);
                Note("held after switch "+await station.Exchange(held,0,reviewToken));
                m=Body(await Cli("metrics")).GetProperty("traffic");
                Require(m.GetProperty("groups").EnumerateArray().Any(x=>x.GetProperty("previous").GetBoolean()&&Value(x,"node")=="G1"));
                Nav.SelectedIndex=0;Picture("switched");
                Note("PASS S03 CLI preview > local authorization > MCP apply > desktop G2; AI1 before/during/after; held G1");
                before=station.Hits;
                Code(await Tool(mcp,"apply_changes",new{plan,requestId="web1"}),"committed");
                Require(station.Hits==before);
                Code(await Cli("apply","--plan","different","--requestId","web1"),"id_conflict");
                Code(await Tool(mcp,"operation",new{operation="web1"}),"known");
                var oldPlan=await SwitchPlan("G1");
                var rollback=await Tool(mcp,"preview_changes",new{version=manager.Version,action="rollback",revision=initial});
                var rid=Value(Body(rollback),"plan");
                Require(manager.Approve(rid,"mcp"));
                Code(await Tool(mcp,"rollback",new{plan=rid,requestId="back1"}),"committed");
                Require(link.Current==0&&manager.Version==initial+2);
                await RequestOn(0);
                Code(await Cli("apply","--plan",oldPlan,"--requestId","stale"),"conflict");
            }
            if(all||scenario=="s04"){
                var old2=await SwitchPlan("G2");
                await manager.Desktop("select",1);Require(link.Current==1);
                Code(await Cli("apply","--plan",old2,"--requestId","stale2"),"conflict");
                if(all){await manager.Desktop("select",0);Require(link.Current==0);}
                else{
                    var restore=await SwitchPlan("G1");
                    Code(await Commit(restore,"retry04"),"committed");
                    int hits=station.Hits;
                    Code(await Cli("apply","--plan",restore,"--requestId","retry04"),"committed");
                    Code(await Cli("apply","--plan",old2,"--requestId","retry04"),"id_conflict");
                    Require(station.Hits==hits&&link.Current==0&&manager.Version==initial+2);
                    await RequestOn(0);
                }
                Note("PASS S04 concurrent previews stale after desktop and MCP commits, exactly one execution on retry");
            }
            if(all||scenario=="s05"){
                foreach(var fault in new[]{Inject.LostSelection,Inject.LostTarget}){
                    var tryPlan=await SwitchPlan("G2");var version=manager.Version;
                    link.Fault=fault;
                    Code(await Commit(tryPlan,"retry-"+fault),"compensated");
                    Require(manager.Version==version&&link.Current==0&&link.Ready==0&&gate.Open);
                    await RequestOn(0);await RequestOn(2,ExplicitPolicy.Private);
                }
                await EndBridge(mcp);await RequestOn(0);
                using(var interrupted=await Bridge()){
                    Code(await Tool(interrupted,"status",new{}),"ok");
                    var orphan=await SwitchPlan("G2");
                    Require(manager.Approve(orphan,"mcp"));
                    link.InFlight=new(TaskCreationOptions.RunContinuationsAsynchronously);link.Continue=new(TaskCreationOptions.RunContinuationsAsynchronously);
                    await Tool(interrupted,"apply_changes",new{plan=orphan,requestId="orphan"},true);
                    await link.InFlight.Task.WaitAsync(reviewToken);
                    interrupted.Kill();await interrupted.WaitForExitAsync(reviewToken);
                    link.Continue.TrySetResult();await Eventually(()=>!manager.Busy);link.Continue=null;link.InFlight=null;
                    Require(link.Current==1);
                    Code(await Cli("operation","--operation","orphan"),"known");
                    int n=station.Hits;
                    Code(await Cli("apply","--plan",orphan,"--requestId","orphan"),"committed");
                    Require(n==station.Hits);await RequestOn(1);
                    await manager.Desktop("select",0);
                }
                Note("PASS S05 response loss compensated, killed MCP during apply, reconnect by operation, no duplicate target hits");
            }
            if(all||scenario=="s07"){
                foreach(var d in new[]{ExplicitPolicy.Ordinary,ExplicitPolicy.Similar,ExplicitPolicy.Private,"store.steampowered.com.invalid",
                    "cdn.steamcontent.com.invalid","api.openai.com","steamcommunity.com","login.steampowered.com","127.0.0.1","www.bilibili.com"}){
                    var x=await Cli("explain","--domain",d);Code(x,"ok");
                    if(d==ExplicitPolicy.Private||d=="api.openai.com")Require(Value(Body(x),"effective")=="dedicated");
                }
                await RequestOn(0,ExplicitPolicy.Similar);await RequestOn(0,"store.steampowered.com.invalid");
                await RequestDenied(gate,"cdn.steamcontent.com.invalid:443",403,gate.Basic,reviewToken);
                await RequestDenied(gate,"127.0.0.1:443",403,gate.Basic,reviewToken);
                await RequestDenied(gate,"ordinary.invalid:80",403,gate.Basic,reviewToken);
                int noChange=manager.Version;
                foreach(var kind in new[]{"exact","suffix"}){
                    var add=await PreviewAction("deny","--domain",ExplicitPolicy.Ordinary,"--kind",kind);
                    Code(await Commit(add,"add-"+kind),"committed");
                    before=station.Hits;
                    await RequestDenied(gate,ExplicitPolicy.Ordinary+":443",403,gate.Basic,reviewToken);
                    if(kind=="suffix")await RequestDenied(gate,"sub.ordinary.invalid:443",403,gate.Basic,reviewToken);
                    Require(before==station.Hits);
                    if(kind=="exact")await RequestOn(0,"sub.ordinary.invalid");
                    var undo=kind=="exact"?await PreviewAction("remove","--domain",ExplicitPolicy.Ordinary,"--kind",kind):
                        await PreviewAction("rollback","--revision",noChange.ToString());
                    Code(await Commit(undo,"undo-"+kind,kind=="exact"?"apply":"rollback"),"committed");
                    await RequestOn(0);
                }
                Code(await Cli("plan","--action","deny","--domain","openai.com","--kind","suffix","--version",manager.Version.ToString()),"protected_or_invalid");
                Note("PASS S07 exact, suffix, remove, rollback, protected rule refused");
            }
            if(all||scenario=="s10"){
                string candidate=await PreviewAction("probe","--group","general","--node","G2");
                before=station.Hits;
                Code(await Cli("probe","--plan",candidate,"--requestId","probe0"),"denied");
                Require(station.Hits==before);
                Code(await Commit(candidate,"probe1","probe"),"measured");
                Require(station.Hits==before+1&&link.Current==0&&await link.Core.ReadGroup(false,reviewToken)==0);
                Code(await Cli("probe","--plan",candidate,"--requestId","probe2"),"denied");
                Note("held after probe "+await station.Exchange(held,0,reviewToken));
                await RequestOn(0);await Cli("metrics");
                Note("PASS S10 no sample, candidate G2 once, current G1 unchanged");
            }
            if(all){
                await Costs(station,gate);
                await FailureCases(station,gate);
            }
        }finally{
            if(!mcp.HasExited){
                try{await EndBridge(mcp);}
                finally{if(!mcp.HasExited)mcp.Kill();}
            }
            await manager.Disconnect();station.Dispose();Require(link.Clean&&station.Clean);
        }
    }

    async Task NativeRules(LoopStation station){
        // Parse the real, un-translated rules in an owned offline kernel. No real endpoint is contacted.
        foreach(bool ai in new[]{false,true}){
            using var temp=Listener();int port=Number(temp);
            var config=OwnedCore.Base();
            config["port"]=port;config["authentication"]=new[]{"test:"+SwitchCore.RandomHex()};
            config["skip-auth-prefixes"]=Array.Empty<string>();
            config["proxies"]=station.Lines.Select((x,i)=>x.Map(i)).ToArray();
            var groups=new List<object>{new{name="Choice",type="select",proxies=new[]{"Line0","Line1"}}};
            if(ai)groups.Add(new{name="Dedicated",type="select",proxies=new[]{"Line2"}});
            config["proxy-groups"]=groups;
            var rules=SwitchCore.NativeRules(new ExplicitPolicy(policy,false),ai,[0,1]);
            config["rules"]=rules;
            using var own=new OwnedCore();temp.Stop();
            try{await own.Run(config,pid=>Owner(port)==pid,reviewToken);}
            finally{own.Dispose();}
            Require(own.Clean&&Owner(port)==0&&station.Hits==0);
            Note($"PASS native rules={rules.Length} dedicated={ai} strict no requests");
        }
    }
    async Task Costs(LoopStation station,EntryGate gate){
        using var desk=Process.GetCurrentProcess();using var child=Process.GetProcessById(link.Core!.OwnerProcess.Pid);
        async Task Segment(string name,Func<Task> task){
            desk.Refresh();child.Refresh();var cpu=desk.TotalProcessorTime;var k=child.TotalProcessorTime;
            var sw=Stopwatch.StartNew();await task();sw.Stop();desk.Refresh();child.Refresh();
            Note($"COST {name} ms={sw.ElapsedMilliseconds} desktopCpuMs={(desk.TotalProcessorTime-cpu).TotalMilliseconds:F2} desktopMiB={desk.WorkingSet64/1048576d:F2} privateMiB={desk.PrivateMemorySize64/1048576d:F2} handles={desk.HandleCount} kernelCpuMs={(child.TotalProcessorTime-k).TotalMilliseconds:F2} kernelMiB={child.WorkingSet64/1048576d:F2} samplers={activeSamplers}");
        }
        ToTray(this,new RoutedEventArgs());Require(!IsVisible);
        await Segment("trayIdle",()=>Task.Delay(1400,reviewToken));
        Show();
        await Segment("foregroundIdle",()=>Task.Delay(1250,reviewToken));
        await Segment("render8",async()=>{for(int i=0;i<8;i++){Nav.SelectedIndex=(i+1)%2;WaitForPaint();await Task.Delay(45,reviewToken);}});
        await Segment("cli8",async()=>{for(int i=0;i<8;i++)Code(await Cli("status"),"ok");});
        await Segment("request8",async()=>{for(int i=0;i<8;i++)await station.Separate(gate,i%2==0?0:2,reviewToken,i%2==0?ExplicitPolicy.Ordinary:ExplicitPolicy.Private);});
    }
    async Task FailureCases(LoopStation station,EntryGate gate){
        var plan=await SwitchPlan("G2");link.Fault=Inject.LostShared;
        Code(await Commit(plan,"lostboth"),"recovery_failed");Require(link.Clean&&!link.Active&&Owner(gate.Port)==0);
        await Cli("status");Picture("failure");
        async Task Start(){await manager.Desktop("connect");Require(link.Current==0&&link.Gateway!.Open);}
        foreach(bool revoke in new[]{false,true}){
            await Start();
            var p=await SwitchPlan("G2");link.Fault=Inject.LateProof;link.Delay=new(TaskCreationOptions.RunContinuationsAsynchronously);
            var pending=Commit(p,revoke?"cancel-revoke":"cancel-stop");
            await Eventually(()=>link.Stage.Contains("迟到"));
            if(revoke)manager.Revoke();else manager.Interrupt();
            link.Delay.TrySetResult();Code(await pending,"cancelled");
            if(revoke){
                Require(link.Isolated&&link.Gateway is {Open:false,AiOpen:true});
                await station.Separate(link.Gateway!,2,reviewToken,ExplicitPolicy.Private);
                await manager.Disconnect();
            }
            await Eventually(()=>!link.Active);
            Require(link.Current==-1&&link.Clean);
        }
        Note("PASS priority stop and revoke suppress late proof");
        int port;
        using(var busy=Listener()){
            port=Number(busy);
            Require(manager.Edit(manager.Records.ToList(),"G1","AI1",port));
            await manager.Desktop("connect");
            Require(!link.Active&&Owner(port)==Environment.ProcessId&&!busy.Pending()&&link.Message.Contains("端口"));
            Note("PASS occupied fixed port failed closed, owner unchanged");
        }
        await Start();Require(link.Gateway!.Port==port);string old=link.Gateway.Basic;
        await manager.Disconnect();await Start();Require(link.Gateway!.Port==port&&old==link.Gateway.Basic);
        using(var restored=await App13(link.Gateway,ExplicitPolicy.Ordinary,old))await station.Exchange(restored,0,reviewToken);
        await manager.Disconnect();Require(manager.RotateEntry());await Start();
        await RequestDenied(link.Gateway!,ExplicitPolicy.Ordinary+":443",407,old,reviewToken);
        Note("PASS fixed port twice, previous credential denied after revocation");await manager.Disconnect();
        Require(manager.Edit(manager.Records.ToList(),"G1","AI1",0));
        await DedicatedCases(station,true);
    }
    async Task DedicatedCases(LoopStation station,bool extra){
        async Task Start(){await manager.Desktop("connect");Require(link.Current==0&&link.Gateway!.Open);}
        link.LoseDedicated=true;await Start();link.LoseDedicated=false;
        Require(link.Dedicated==-1&&link.DedicatedError=="lost_receipt");
        await RequestDenied(link.Gateway!,ExplicitPolicy.Private+":443",503,link.Gateway!.Basic,reviewToken);
        Note("PASS lost_receipt rejected at gate, dedicated unavailable");
        await manager.Disconnect();
        await Start();
        Require(link.Dedicated==2&&link.AiVerifiedAt!=null);
        Note("Dedicated rechecked "+await station.Separate(link.Gateway!,2,reviewToken,ExplicitPolicy.Private));
        if(extra){
            var disconnect=await PreviewAction("disconnect");
            Code(await Commit(disconnect,"disconnect01"),"disconnected");
            var reconnect=await PreviewAction("connect");
            Code(await Commit(reconnect,"connect01"),"verified");
            Require(link.Current==0&&link.Dedicated==2);
            Note("PASS authorized CLI disconnect and reconnect");
            station.Fail(1);
            var bad=await PreviewAction("probe","--group","general","--node","G2");
            Code(await Commit(bad,"badprobe","probe"),"probe_failed");
            await Cli("metrics");Require(link.Current==0);
            await station.Separate(link.Gateway!,0,reviewToken);
        }
        await manager.Disconnect();
        station.Fail(2);
        int generalHits=station.CountFor(0);
        await Start();Require(link.Dedicated<0&&station.CountFor(0)==generalHits+1);
        await RequestDenied(link.Gateway!,ExplicitPolicy.Private+":443",503,link.Gateway!.Basic,reviewToken);
        Note("PASS unavailable AI, no general receipt, general remains usable");
        await manager.Disconnect();station.Dispose();
        foreach(string fault in new[]{"missing","trust","name"}){
            using var isolated=new LoopStation();isolated.Multi();await isolated.Add("G1","",reviewToken);
            if(fault!="missing")await isolated.Add("AI1",fault,reviewToken);
            isolated.Begin();
            var rows=isolated.Lines.Select(x=>Coordinator.New(x.Node,x.Label=="AI1",false,x.Label)).ToList();
            link.Station=isolated;
            Require(manager.Edit(rows,"G1","AI1",0));
            await Start();Require(link.Dedicated==-1);
            int n=isolated.Hits;
            await RequestDenied(link.Gateway!,ExplicitPolicy.Private+":443",fault=="missing"?403:503,link.Gateway!.Basic,reviewToken);
            Require(n==isolated.Hits&&isolated.CountFor(1)==0);
            Note("PASS S06 "+fault+" "+(link.DedicatedError??"unconfigured")+" blocked no target hits, lookalike "+await isolated.Separate(link.Gateway!,0,reviewToken,ExplicitPolicy.Similar));
            await manager.Disconnect();isolated.Dispose();
        }
    }
}
