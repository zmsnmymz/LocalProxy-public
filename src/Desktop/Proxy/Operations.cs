using System.Diagnostics;
using System.IO;
using DshProxy.Core;
using DshProxy.Runtime;

namespace DshProxy.Desktop.Proxy;

internal sealed partial class Coordinator
{
    internal sealed record Proposal(string Id,Request Request,string Origin,int Generation,int Serial,long Epoch,
        string? From,string? To,string[] Affected,bool Disconnects,int Budget,long Expires,DateTimeOffset Deadline);
    sealed record Grant(string Plan,string Channel,Caller? Bridge,long Expires);
    sealed record Applied(Request Body,string? Result);
    readonly Dictionary<string,Proposal> plans=[];
    readonly Dictionary<string,Applied> operations=[];
    Grant? grant;
    long epoch;
    CancellationTokenSource? cancel;
    bool writing,measuring,switching;
    internal Caller? LatestBridge;
    // A dictionary may recycle an older slot after a version change. Show only the submitted plan.
    string? latestId;
    internal Proposal? Latest=>latestId!=null&&plans.TryGetValue(latestId,out var p)&&Fresh(p)?p:null;
    internal bool Permitted=>grant is {} g&&g.Expires>Environment.TickCount64&&plans.TryGetValue(g.Plan,out var p)&&Fresh(p);
    internal bool Approve(string id,string channel,int seconds=90){
        if(id!=latestId||!plans.TryGetValue(id,out var p)||!Fresh(p)||Busy||!CanManage()||Editing||DownloadIssue(p.Request)!=null||
           channel is not ("desktop" or "cli" or "mcp")||channel=="mcp"&&LatestBridge==null||
           channel=="desktop"&&p.Origin!="desktop"||p.Origin=="desktop"&&channel!="desktop")return false;
        grant=new(id,channel,channel=="mcp"?LatestBridge:null,Math.Min(p.Expires,Environment.TickCount64+1000L*Math.Clamp(seconds,0,90)));
        Changed?.Invoke();return true;
    }
    bool Fresh(Proposal p)=>p.Epoch==epoch&&p.Generation==Generation&&p.Serial==Link.Serial&&p.Request.Version==Version&&p.Expires>Environment.TickCount64;
    // Check again at approval and execution. Neither a selected-but-unverified link nor an
    // isolated general group may borrow the dedicated group or use the candidate path.
    string? DownloadIssue(Request q){
        if(q.Action!="download")return null;
        if(q.Path is not ("kernel" or "entry"))return "invalid_path";
        var name=Lab?ExplicitPolicy.Download:Comparison.Host;
        if(Policy.Decide(name,Rules,PrivateSelected>=0).Action!="general")return "target_blocked";
        if(q.Path=="kernel")return null;
        if(Selected<0||Id(Selected)!=q.Node||Records[Selected].Dedicated)return "not_current";
        if(Records[Selected].Value.Family!=q.Family)return "family_mismatch";
        if(Link.Stopping||Link.Busy||Link.Isolated||Link.Ready!=Selected||Link.Current!=Selected||
           Link.VerifiedAt==null||Link.Gateway is not {Open:true} gate||gate.General!=Selected||
           gate.Blocks!=Rules||Link.Core is not {} core||core.Routing?.Policy!=Policy)return "entry_unavailable";
        try{
            return core.Intact()&&Wire.Owner(gate.Port)==Environment.ProcessId?null:"entry_unavailable";
        }catch(Exception e) when(e is IOException or InvalidDataException or UnauthorizedAccessException or InvalidOperationException){
            return "entry_unavailable";
        }
    }
    string Preview(Request q,Caller caller,out Proposal? plan){
        plan=null;
        string Deny(string code)=>Answer(q,code,ok:false);
        if(q.Version!=Version)return Deny("conflict");
        if(Busy||Editing||!CanManage()||!Attached)return Deny("busy");
        if(Store!.Blocked&&q.Action!="disconnect")return Deny("recovery_required");
        if(q.Plan!=null||q.Operation!=null||q.Method!="plan"||
           q.Action is not ("deny" or "remove")&&(q.Domain!=null||q.Kind!=null)||
           q.Action!="compare"&&q.Other!=null||
           q.Action!="download"&&(q.Family!=null||q.Sample!=null||q.Path!=null)||
           q.Action is not ("select" or "probe" or "compare" or "download")&&(q.Node!=null||q.Group!=null)||
           q.Action!="rollback"&&q.Revision!=null||q.Action!="import"&&q.Batch!=null)return Deny("invalid");
        DownloadBudget? download=null;
        string? from=null,to=null;int budget=0;
        string[] affected=["general"];
        switch(q.Action){
            case "download":
                var chosen=Records.SingleOrDefault(x=>x.Id==q.Node&&!x.Dedicated);
                if(!Link.Active||Link.Core==null||q.Group!="general"||chosen==null)return Deny("invalid_node");
                if(q.Family is not ("IPv4" or "IPv6")||chosen.Value.Family!=q.Family)return Deny("family_mismatch");
                download=DownloadBudget.Single(q.Family,chosen.Value.Family,q.Sample);
                if(download==null)return Deny("invalid_sample");
                q=q with{Path=q.Path??"kernel"};
                if(DownloadIssue(q) is {} issue)return Deny(issue);
                to=q.Node;budget=1;affected=["measurement"];break;
            case "compare":
                download=DownloadBudget.Pair;
                if(!Link.Active||Link.Core==null||q.Group!="general"||q.Node==q.Other||
                   !Records.Any(n=>n.Id==q.Node&&!n.Dedicated)||!Records.Any(n=>n.Id==q.Other&&!n.Dedicated))return Deny("invalid_node");
                if(!Lab&&Policy.Decide(Comparison.Host,Rules,false).Action!="general")return Deny("target_blocked");
                from=q.Node;to=q.Other;budget=2;affected=["measurement"];break;
            case "select":case "probe":
                var line=Records.SingleOrDefault(n=>n.Id==q.Node);
                if(line==null||q.Group!=(line.Dedicated?"dedicated":"general"))return Deny("invalid_node");
                if(q.Action=="probe"&&(!Link.Active||line.Dedicated))return Deny("unsupported_probe");
                if(Link.Active&&line.Dedicated)return Deny("disconnect_first");
                from=Id(line.Dedicated?PrivateSelected:Selected);to=line.Id;affected=[q.Group];
                budget=q.Action=="probe"?1:Link.Active?(Link.Dedicated>=0?3:2):0;
                break;
            case "deny":case "remove":
                var block=new Block(q.Domain?.ToLowerInvariant()??"",q.Kind??"exact");
                if(!Policy.Accept(block))return Deny("protected_or_invalid");
                if(Rules.Contains(block)==(q.Action=="deny")||q.Action=="deny"&&Rules.Length>=64)return Deny("conflict");
                from=q.Action=="deny"?"policy":"deny";to=q.Action=="deny"?"deny":"policy";
                break;
            case "connect":
                if(Link.Active||Selected<0||PrivateSelected<0&&Records.Any(x=>x.Dedicated))return Deny("not_ready");
                to=Id(Selected);affected=["general","dedicated"];
                budget=PrivateSelected>=0?2:caller.Channel=="desktop"&&!Lab&&Records[Selected].Value.Fingerprint==null?0:1;break;
            case "disconnect":affected=["general","dedicated"];break;
            case "rollback":
                if(q.Revision is not int rev||rev==Version||!available.Contains(rev))return Deny("invalid_revision");
                var old=Store.ReadProfile(rev);
                if(Link.Active&&(old.Dedicated!=Id(PrivateSelected)||old.Port!=Port||old.General==null||
                    !old.Slots.SequenceEqual(Records.Select(x=>x.Slot))))return Deny("disconnect_first");
                from=Id(Selected);to=old.General;
                if(!Link.Active)affected=["general","dedicated","static"];
                budget=Link.Active&&from!=to?(Link.Dedicated>=0?3:2):0;
                break;
            case "import":
                if(Link.Active||Batch==null||Batch.Id!=q.Batch||Batch.Version!=Version||Batch.Until<=Environment.TickCount64)return Deny("invalid_batch");
                affected=["static"];to=Batch.Nodes.Length+" nodes";break;
            default:return Deny("invalid_action");
        }
        if(!Lab&&budget>0&&download==null&&Policy.Decide("example.com",Rules,false).Action!="general")return Deny("target_blocked");
        foreach(var stale in plans.Values.Where(x=>!Fresh(x)).ToArray())plans.Remove(stale.Id);
        if(plans.Count>=32){
            if(caller.Channel!="desktop")return Deny("capacity");
            plans.Remove(plans.Keys.First());
        }
        var p=new Proposal(Request.Id(),q,caller.Channel,Generation,Link.Serial,epoch,from,to,affected,q.Action=="disconnect",
            budget,Environment.TickCount64+120000,DateTimeOffset.UtcNow.AddMinutes(2));
        grant=null;plans.Add(p.Id,p);latestId=p.Id;plan=p;
        if(caller.Channel!="desktop")Changed?.Invoke();
        return Answer(q,"preview",new{plan=p.Id,instance=Instance,baseVersion=Version,p.Generation,q.Action,p.From,p.To,q.Kind,
            q.Domain,q.Revision,p.Affected,unchanged=affected.SequenceEqual(["general"])?new[]{"dedicated"}:Array.Empty<string>(),
            cancelImpact=download!=null||q.Action=="probe"?"stop_measurement":budget>=2&&(q.Action is "select" or "rollback")&&Link.Dedicated>=0?"pause_general_or_stop_all":"stop_session_if_in_flight",
            p.Disconnects,oldTunnels=p.Disconnects?"closed":"unchanged",requiresApproval=true,p.Deadline,p.Budget,
            q.Path,comparison=download==null?null:Comparison.Describe(Lab,download,q.Family,q.Path??"kernel"),
            target=budget==0?"none":Lab?"synthetic_loopback":q.Path=="entry"?"fixed_https_download":download!=null?Comparison.Host:"example.com",failure=download!=null?"stop_no_retry":budget==3?"reverify_previous_then_isolate_or_stop":budget==2?"reverify_or_stop":"no_fallback"});
    }
    string Lookup(Request q){
        if(operations.TryGetValue(q.Operation!,out var prior))return prior.Result==null?
            Answer(q,"running",new{q.Operation}):Answer(q,"known",System.Text.Json.JsonSerializer.Deserialize<object>(prior.Result));
        if(Store?.Interrupted==q.Operation)return Answer(q,"interrupted",ok:false);
        var item=Store?.Book.Recent.FirstOrDefault(x=>x.Operation==q.Operation);
        return item==null?Answer(q,"unknown",ok:false):Answer(q,"recorded",item);
    }
    async Task<string> Apply(Request q,Caller caller){
        string Deny(string code)=>Answer(q,code,ok:false);
        if(operations.TryGetValue(q.RequestId,out var prior)){
            if(prior.Body!=q)return Deny("id_conflict");
            return prior.Result??Answer(q,"running",new{operation=q.RequestId});
        }
        if(Store?.Book.Recent.Any(x=>x.Operation==q.RequestId)==true)return Deny("id_conflict");
        if(q.Plan==null||!plans.TryGetValue(q.Plan,out var p))return Deny("unknown_plan");
        if(!Fresh(p))return Deny(p.Expires<=Environment.TickCount64?"expired":"conflict");
        if(q.Path!=null&&(q.Method!="probe"||p.Request.Action!="download"||q.Path!=p.Request.Path))return Deny("path_mismatch");
        if(q!=new Request(q.Method,q.RequestId,Plan:p.Id,Path:q.Path))return Deny("invalid");
        if(grant is not {} g||g.Plan!=p.Id||g.Channel!=caller.Channel||g.Bridge!=null&&g.Bridge!=caller)return Deny("denied");
        if(g.Expires<=Environment.TickCount64)return Deny("expired");
        var cmd=p.Request;
        if((cmd.Action switch{"probe" or "compare" or "download"=>"probe","rollback"=>"rollback",_=>"apply"})!=q.Method)return Deny("wrong_operation");
        if(Busy||Editing||!CanManage())return Deny("busy");
        if(!p.Disconnects&&Store!.Blocked)return Deny("recovery_required");
        grant=null;writing=true;measuring=cmd.Action is "probe" or "compare" or "download";
        cancellationSource=null;
        if(measuring)measurement=null;
        LastOperation=q.RequestId;
        operations[q.RequestId]=new(q,null);
        using var cts=cancel=new CancellationTokenSource();
        string result;
        try{
            // Stopping never depends on disk health. Replay stays in this session only.
            if(!p.Disconnects)Store!.Begin(q.RequestId);
            string code=await Execute(p,q.RequestId,cts.Token);
            bool success=code is "committed" or "saved_offline" or "entry_ready" or "verified" or "disconnected" or "measured";
            if(!p.Disconnects&&!Store!.Book.Recent.Any(x=>x.Operation==q.RequestId))Store.Outcome(q.RequestId,code,code=="verified"&&Records.All(x=>x.Remember));
            Last=code;
            result=Answer(q,code,new{operation=q.RequestId,action=cmd.Action,cmd.Path,from=p.From,to=p.To,actual=Id(Link.Ready),ai=Id(Link.Dedicated),
                Link.VerifiedAt,Link.AiVerifiedAt,scope=code=="recovery_failed"?"whole_session":Link.Isolated?"general":"explicit",generalReady=Link.Gateway?.Open==true,aiReady=Link.Gateway?.AiOpen==true,verified=Id(Link.Current),probe=measuring?measurement:null},success);
        }catch{
            if(!measuring&&Link.Active)await Link.Stop("无法保存本次状态，入口已关闭。请检查磁盘并使用离线恢复。");
            Last="write_failed";
            // No retry of a failed write. An unresolved journal belongs to explicit recovery.
            if(!p.Disconnects)Store?.Abandon(q.RequestId);
            result=Deny(Last);
        }finally{writing=measuring=false;cancel=null;}
        operations[q.RequestId]=new(q,result);
        if(operations.Count>256){var first=operations.First();operations.Remove(first.Key);plans.Remove(first.Value.Body.Plan!);}
        Changed?.Invoke();
        return result;
    }
    async Task<string> Execute(Proposal p,string op,CancellationToken ct){
        var q=p.Request;
        var rows=Records.ToList();string? g=Id(Selected),ai=Id(PrivateSelected);int port=Port;var rules=Rules;
        switch(q.Action){
            case "connect":
                Prepare();Generation++;
                await Link.Start(Nodes,Selected,p.Budget>0);
                if(ct.IsCancellationRequested||!Link.Active)return ct.IsCancellationRequested?"cancelled":Link.PortConflict?"port_in_use":"connect_failed";
                return Link.Isolated?"general_unavailable":Link.Current>=0?"verified":"entry_ready";
            case "disconnect":await Link.Stop();Generation++;return "disconnected";
            case "compare":case "download":return await Compare(q,op,ct);
            case "probe":return await Probe(Records.FindIndex(n=>n.Id==q.Node),ct);
            case "import":
                if(Batch==null||Batch.Id!=q.Batch||Batch.Until<=Environment.TickCount64)return "expired";
                rows.AddRange(Batch.Nodes);break;
            case "rollback":
                var old=Store!.ReadProfile(q.Revision!.Value);
                rows=Store.Resolve(old);if(rows.Count!=old.Slots.Length)return "key_missing";
                g=old.General;ai=old.Dedicated;port=old.Port;rules=old.Rules;break;
            case "deny":case "remove":
                var block=new Block(q.Domain!.ToLowerInvariant(),q.Kind??"exact");
                rules=q.Action=="deny"?[..Rules,block]:Rules.Where(x=>x!=block).ToArray();break;
            case "select":
                if(q.Group=="dedicated")ai=q.Node;else g=q.Node;
                break;
        }
        bool checkedLine=Link.Active&&p.Budget>=2;
        if(checkedLine){
            int i=Records.FindIndex(x=>x.Id==g);
            int previous=Link.Current;
            switching=true;Link.Hold=true;
            try{await Link.Start(Nodes,i,true);}finally{switching=false;Link.Hold=false;}
            if(ct.IsCancellationRequested||p.Epoch!=epoch)return "cancelled";
            if(!Link.Active||Link.Gateway==null)return "recovery_failed";
            if(Link.Isolated)return "general_unavailable";
            if(Link.Message.Length!=0||Link.Current!=i){
                if(previous>=0&&Link.Current==previous){Link.Gateway.Open=true;return "compensated";}
                await Link.Stop();return "recovery_failed";
            }
            if(Link.Dedicated>=0&&await Link.Core!.ReadGroup(true,ct)!=Link.Dedicated)throw new IOException();
        }
        if(ct.IsCancellationRequested||p.Epoch!=epoch)return "cancelled";
        Save(rows,g,ai,port,rules,op,checkedLine);
        if(checkedLine)Link.Gateway!.Open=true;
        return Last;
    }
    object? measurement;
    async Task<string> Probe(int i,CancellationToken ct){
        if(i<0||Link.Core==null||Records[i].Dedicated)return "unsupported_probe";
        using var timeout=CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(12000);
        var token=timeout.Token;var sw=Stopwatch.StartNew();
        long? handshake=null;
        string stage="connect";
        var core=Link.Core!;int previous=Link.Ready;
        try{
            var config=core.Routing!;
            using var stream=await core.Dial(config.Map(Lab?"probe.invalid":"example.com"),token,i);
            handshake=sw.ElapsedMilliseconds;stage="target";
            if(Lab)await Link.Station!.Exchange(stream,i,token);
            else await ClientWire.CheckHttps(stream,token);
            var response=sw.ElapsedMilliseconds;
            stage="selection";
            if(await core.ReadGroup(false,token)!=previous||Link.Core!=core)throw new IOException();
            token.ThrowIfCancellationRequested();
            measurement=new{node=Id(i),at=DateTimeOffset.UtcNow,connectMs=handshake,targetMs=response-handshake,source="isolated_candidate",count=1,stage="ok"};
            return "measured";
        }catch{
            measurement=new{node=Id(i),at=DateTimeOffset.UtcNow,connectMs=handshake,targetMs=(long?)null,source="isolated_candidate",count=1,stage};
            return ct.IsCancellationRequested?"cancelled":"probe_failed";
        }
    }
}
