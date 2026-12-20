using DshProxy.Core;
using DshProxy.Desktop.Proxy;
using DshProxy.Runtime;
using System.IO;
using System.Text.Json;
using System.Windows.Controls;
using static DshProxy.Desktop.Proxy.Wire;
using Coordinator=DshProxy.Desktop.Proxy.Coordinator;
using Shape=DshProxy.Desktop.Proxy.LoopStation.Shape;

namespace DshProxy.Desktop;
public partial class Shell
{
    async Task VerifyDownloads(bool entrySuite){
        Note("0.22.0 | synthetic signed loopback only | independent CLI and MCP");
        Require(manager.Lab&&manager.Version==0);
        using var station=new LoopStation();station.Multi();
        foreach(bool six in new[]{false,true}){
            await station.Add(six?"G2":"B","",reviewToken,v6:six);
            var line=station.Lines[^1];var n=line.Node;
            var mapped=PersonalNode.Create(n.Name,six?"2600:1111:2222::1":"11.22.33.44",n.Port.ToString(),n.Auth,n.Sni,
                n.Obfs,station.Pins[^1],new(null,null,16777216,16777216,41943040,41943040));
            station.Lines[^1]=new(){Node=mapped,TestPort=n.Port,V6=six,Label=six?"V6":"V4"};
        }
        await station.Add("AI1","",reviewToken);
        station.Begin();link.Station=station;
        Require(manager.Edit(station.Lines.Select(x=>Coordinator.New(x.Node,x.Label=="AI1",false,x.Label)).ToList(),"V4","AI1",0));
        await manager.Desktop("connect");
        Require(link.Current==0&&link.Dedicated==2&&link.Gateway!.Open&&link.Gateway.AiOpen);
        var gate=link.Gateway!;var owner=link.Core!;
        using var mcp=await Bridge();
        try{
            using var ai=await Connect(gate.Port,Environment.ProcessId,()=>gate.AiOpen,reviewToken);
            await ClientWire.Establish(ai,ExplicitPolicy.Private+":443",gate.Basic,reviewToken);
            Note("AI before "+await station.Exchange(ai,2,reviewToken));
            int initialHits=station.Hits;
            string ver=manager.Version.ToString();
            Task<JsonElement> Plan(params string[] more)=>Cli(["plan","--version",ver,"--action","download","--group","general",..more]);
            Code(await Plan("--node","V4"),"family_mismatch");
            Code(await Plan("--node","V4","--family","IPv6"),"family_mismatch");
            Code(await Plan("--node","V4","--family","IPv4","--sample","100MB"),"invalid_sample");
            Code(await Plan("--node","AI1","--family","IPv4"),"invalid_node");
            Code(await Plan("--node","V4","--family","IPv4","--other","V6"),"invalid");
            Code(await Plan("--node","V4","--family","IPv4","--url","example.invalid"),"invalid");
            Code(await Cli("plan","--version",ver,"--action","compare","--group","general","--node","V4","--other","V6","--sample","20MB"),"invalid");
            var unapproved=await Plan("--node","V4","--family","IPv4");
            Code(unapproved,"preview");
            var preview=Body(unapproved);
            Require(preview.GetProperty("comparison").GetProperty("maxBodyBytes").GetInt32()==1_000_000);
            string blocked=Value(preview,"plan");
            Code(await Tool(mcp,"probe_nodes",new{plan=blocked,requestId="denied08"}),"denied");
            Require(manager.Approve(blocked,"cli",0));
            Code(await Cli("probe","--plan",blocked,"--requestId","expired08"),"expired");
            Require(station.Hits==initialHits);
            Note("PASS no requests on mismatch, invalid preset, dedicated, missing family, extra parameter, unapproved or expired");
            async Task<(long Count,long Up,long Down)> Meter(){
                var t=Body(await Tool(mcp,"get_metrics",new{})).GetProperty("traffic");
                return (t.GetProperty("generalConnects").GetInt64(),t.GetProperty("upload").GetInt64(),t.GetProperty("download").GetInt64());
            }
            async Task Run(string op,bool six,string size,Shape shape,string outcome,bool bridge,bool revoke=false,bool exit=false,string? path=null){
                string id=six?"V6":"V4",family=six?"IPv6":"IPv4";
                int before=station.Hits,targets=station.DownloadHits,via=station.CountFor(six?1:0);
                var previous=entrySuite?await Meter():default;
                station.Response=shape;
                var args=new Dictionary<string,object>{{"action","download"},{"group","general"},{"version",manager.Version},
                    {"node",id},{"family",family},{"sample",size}};
                if(path!=null)args.Add("path",path);
                var planned=bridge?await Tool(mcp,"preview_changes",args):
                    await Plan(["--node",id,"--family",family,"--sample",size,..path==null?Array.Empty<string>():new[]{"--path",path}]);
                Code(planned,"preview");
                var data=Body(planned);var plan=Value(data,"plan");
                int bytes=size=="20MB"?20_000_000:1_000_000;
                var budget=data.GetProperty("comparison");
                Require(budget.GetProperty("maxBodyBytes").GetInt32()==bytes&&budget.GetProperty("requests").GetInt32()==1&&
                    budget.GetProperty("totalSeconds").GetInt32()==(size=="20MB"?60:20)&&Value(budget,"family")==family);
                string expectedPath=path??"kernel";
                Require(Value(data,"path")==expectedPath&&Value(budget,"path")==expectedPath&&
                    manager.Latest?.Id==plan&&manager.Latest.Request.Path==expectedPath&&Value(budget,"endpoint")==ExplicitPolicy.Download);
                if(entrySuite){
                    Nav.SelectedIndex=5;WaitForPaint();
                    var card=Find<TextBlock>(Extra).Single(x=>x.Text.Contains(plan,StringComparison.Ordinal)).Text;
                    Require(card.Contains(expectedPath=="entry"?"当前应用认证入口":"内核测量指定候选",StringComparison.Ordinal)&&
                        card.Contains(family,StringComparison.Ordinal)&&card.Contains($"({id})",StringComparison.Ordinal)&&
                        card.Contains($"{bytes/1_000_000} MB",StringComparison.Ordinal));
                    Press(TestControl<Button>(Extra,bridge?"ApproveMcp":"ApproveCli"));
                    await Eventually(()=>manager.Permitted);
                    Note($"APPROVED {op} {(bridge?"MCP":"CLI")} {expectedPath} {id} {family} {bytes}");
                }else Require(manager.Approve(plan,bridge?"mcp":"cli"));
                if(revoke||exit)station.BodyStarted=new(TaskCreationOptions.RunContinuationsAsynchronously);
                var submit=new Dictionary<string,object>{{"plan",plan},{"requestId",op}};
                if(path!=null)submit.Add("path",path);
                Task<JsonElement> Start()=>bridge?Tool(mcp,"probe_nodes",submit):Cli("probe","--plan",plan,"--requestId",op);
                if(entrySuite){
                    var wrong=expectedPath=="entry"?"kernel":"entry";
                    Code(bridge?await Tool(mcp,"probe_nodes",new{plan,requestId=op,path=wrong}):
                        await Cli("probe","--plan",plan,"--requestId",op,"--path",wrong),"path_mismatch");
                    Require(station.Hits==before);
                }
                if(bridge)Code(await Cli("probe","--plan",plan,"--requestId",op+"other"),"denied");
                var pending=Start();
                if(revoke||exit){
                    await station.BodyStarted!.Task.WaitAsync(TimeSpan.FromSeconds(10),reviewToken);
                    Code(await Cli("operation","--operation",op),"running");
                    if(entrySuite){
                        Code(await Cli("probe","--plan",plan,"--requestId",op,"--path","entry"),"running");
                        Code(await Plan("--node","V4","--family","IPv4","--path","entry"),"busy");
                    }
                    if(exit)owner.OwnerProcess.ForceExitForTest();else manager.Revoke();
                    station.BodyStarted=null;
                }
                var response=await pending;
                var probe=Body(response).GetProperty("probe");
                var sample=probe.GetProperty("samples")[0];
                Require(Value(Body(response),"path")==expectedPath&&Value(probe,"path")==expectedPath&&
                    Value(probe.GetProperty("budget"),"path")==expectedPath&&Value(sample,"path")==expectedPath);
                string got=Value(sample,"outcome");
                int actual=sample.GetProperty("bytes").GetInt32();
                Note($"RESULT {op} desired={outcome} got={got} bytes={actual}");
                Require(got==outcome&&Value(probe,"operation")==op&&Value(sample,"upstreamFamily")==family);
                bool ok=outcome=="complete";
                Code(response,ok?"measured":outcome=="cancelled"?"cancelled":outcome.EndsWith("_timeout")?"timeout":"probe_failed");
                Require(probe.GetProperty("completed").GetInt32()==(ok?1:0)&&probe.GetProperty("started").GetInt32()==1);
                Require(ok==sample.GetProperty("complete").GetBoolean()&&actual<=bytes&&
                    ok==(sample.GetProperty("endToEndMbps").ValueKind==JsonValueKind.Number)&&
                    ok==(sample.GetProperty("bodyMbps").ValueKind==JsonValueKind.Number));
                if(ok)Require(bytes==actual);
                if(shape==Shape.Short)Require(actual==4_296_366);
                if(shape==Shape.Slow)Require(sample.GetProperty("totalMs").GetDouble()>17000);
                if(shape==Shape.NoHeaders)Require(actual==0&&Value(sample,"stage")=="headers");
                if(actual>0)Require(sample.GetProperty("lastProgressMs").GetDouble()>=sample.GetProperty("responseHeadersMs").GetDouble());
                string source=outcome switch{"total_timeout"=>"deadline","idle_timeout"=>"no_progress","proxy_exited"=>"core_exit","cancelled"=>"user_revoke",_=>""};
                Require((Value(sample,"cancelSource")??"")==source);
                var recorded=await Tool(mcp,"operation",new{operation=op});
                Code(recorded,"known");
                Require(Body(recorded).GetRawText()==response.GetRawText());
                int priorReplay=station.DownloadHits;
                Require((await Start()).GetRawText()==response.GetRawText());
                Require(station.Hits==before+1&&station.DownloadHits==targets+1&&station.DownloadHits==priorReplay&&
                    station.CountFor(six?1:0)==via+1);
                if(entrySuite){
                    Code(await Cli("probe","--plan",plan,"--requestId",op,"--path",expectedPath=="entry"?"kernel":"entry"),"id_conflict");
                    if(!revoke)Code(bridge?await Tool(mcp,"probe_nodes",new{plan,requestId=op+"again"}):
                        await Cli("probe","--plan",plan,"--requestId",op+"again"),"denied");
                    var after=await Meter();
                    var accepted=after.Count-previous.Count;var up=after.Up-previous.Up;var down=after.Down-previous.Down;
                    Note("METER "+Request.Json(new{op,accepted,up,down,targets=station.DownloadHits-targets,
                        replay=station.DownloadHits-priorReplay,selected=link.Current,dedicated=link.Dedicated}));
                    Require(expectedPath=="entry"?accepted==1&&up>0&&down>actual:accepted==0&&up==0&&down==0);
                    Require(station.Hits==before+1&&station.DownloadHits==priorReplay);
                }
                if(!exit){
                    Require(link.Core==owner&&owner.Intact()&&link.Gateway==gate&&link.Current==0&&link.Dedicated==2&&gate.Open&&gate.AiOpen);
                    Note($"PASS {op} one target, operation and replay identical, selection unchanged, AI held "+await station.Exchange(ai,2,reviewToken));
                }else{
                    await Eventually(()=>!link.Active);
                    Require(link.Clean&&Owner(gate.Port)==0);
                    Note("PASS proxy exit classified, no listener, operation retained, retry zero");
                }
            }
            if(entrySuite){
                var meter=await Meter();
                Code(await Plan("--node","V4","--family","IPv4","--path","auto"),"invalid_path");
                Code(await Plan("--node","V4","--family","IPv6","--path","entry"),"family_mismatch");
                Code(await Plan("--node","AI1","--family","IPv4","--path","entry"),"invalid_node");
                Code(await Tool(mcp,"preview_changes",new{action="download",version=manager.Version,group="general",
                    node="V6",family="IPv6",path="entry"}),"not_current");
                Code(await Cli("plan","--version",ver,"--action","compare","--group","general","--node","V4","--other","V6","--path","entry"),"invalid_path");
                Task<JsonElement> Current()=>Plan("--node","V4","--family","IPv4","--path","entry");
                var superseded=Value(Body(await Current()),"plan");
                var planned=await Current();Code(planned,"preview");Require(!manager.Approve(superseded,"cli"));var id=Value(Body(planned),"plan");
                Code(await Cli("probe","--plan",id,"--requestId","unapproved09"),"denied");
                Require(manager.Approve(id,"cli",0));
                Code(await Cli("probe","--plan",id,"--requestId","expired09"),"expired");
                Require(manager.Approve(id,"cli"));
                gate.Open=false; // Simulate loss of ordinary admission only after approval.
                try{
                    Code(await Current(),"entry_unavailable");
                    Require(!manager.Approve(id,"cli"));
                    var stopped=await Cli("probe","--plan",id,"--requestId","closed09");
                    Code(stopped,"probe_failed");
                    var denied=Body(stopped).GetProperty("probe");
                    Require(Value(denied,"path")=="entry"&&Value(denied,"reason")=="entry_unavailable"&&
                        denied.GetProperty("started").GetInt32()==0&&denied.GetProperty("samples").GetArrayLength()==0);
                }finally{gate.Open=true;}
                Code(await Cli("probe","--plan",id,"--requestId","closed09"),"probe_failed");
                Code(await Cli("probe","--plan",id,"--requestId","other09"),"denied");
                var stale=Value(Body(await Current()),"plan");
                async Task Rule(string action){
                    var rule=await PreviewAction(action,"--domain",ExplicitPolicy.Download,"--kind","exact");
                    Code(await Commit(rule,action+"09"),"committed");ver=manager.Version.ToString();
                }
                await Rule("deny");
                Code(await Cli("probe","--plan",stale,"--requestId","stale09"),"conflict");
                Code(await Current(),"target_blocked");
                Code(await Plan("--node","V4","--family","IPv4"),"target_blocked");
                using(var blockedClient=await Connect(gate.Port,Environment.ProcessId,()=>gate.Open,reviewToken)){
                    try{
                        await ClientWire.Establish(blockedClient,ExplicitPolicy.Download+":443",gate.Basic,reviewToken);
                        throw new InvalidOperationException("Block bypassed");
                    }catch(InvalidDataException){Require(gate.LastStep=="target");}
                }
                await Rule("remove");
                Require(station.Hits==initialHits&&station.DownloadHits==0&&meter==await Meter());
                Note("PASS guards no target no ordinary CONNECT wrong node family path late approval expiry closed blocked stale");
                await Run("default09",false,"1MB",Shape.Chunked,"complete",false);
                await Run("entry09",false,"1MB",Shape.Chunked,"complete",true,path:"entry");
                await Run("otherFamily09",true,"1MB",Shape.Normal,"complete",true,path:"kernel");
                await Run("full09",false,"20MB",Shape.Normal,"complete",false,path:"entry");
                await Run("short09",false,"20MB",Shape.Short,"truncated",false,path:"entry");
                await Run("redirect09",false,"1MB",Shape.Redirect,"http_status",true,path:"entry");
                await Run("cancel09",false,"1MB",Shape.Stall,"cancelled",true,true,path:"entry");
                Require(station.DownloadHits==7&&link.Gateway==gate&&link.Core==owner&&gate.Open&&gate.AiOpen);
                Note("PASS 7 downloads, 5 ordinary authenticated CONNECT, 2 kernel, signed AI tunnel held");
                await EndBridge(mcp);
                return;
            }
            await Run("short08",false,"20MB",Shape.Short,"truncated",true);
            await Run("cancel08",true,"1MB",Shape.Stall,"cancelled",false,true);
            await Run("chunk08",true,"1MB",Shape.Chunked,"complete",true);
            await Run("ambiguous08",false,"1MB",Shape.Ambiguous,"invalid_response",false);
            await Run("redirect08",false,"1MB",Shape.Redirect,"http_status",true);
            await Run("idle08",false,"1MB",Shape.Stall,"idle_timeout",false);
            await Run("headers08",true,"1MB",Shape.NoHeaders,"idle_timeout",true);
            await Run("deadline08",true,"1MB",Shape.Drip,"total_timeout",false);
            await Run("slow08",false,"20MB",Shape.Slow,"complete",true);
            await Run("exit08",true,"20MB",Shape.Stall,"proxy_exited",true,false,true);
            await EndBridge(mcp);
        }finally{
            if(!mcp.HasExited)mcp.Kill();
            await manager.Disconnect();station.Dispose();Require(station.Clean);
        }
    }
}
