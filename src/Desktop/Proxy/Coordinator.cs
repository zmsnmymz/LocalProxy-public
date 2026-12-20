using System.IO;
using System.Windows.Threading;
using System.Diagnostics;
using DshProxy.Core;
using DshProxy.Runtime;

namespace DshProxy.Desktop.Proxy;

// All mutable management state runs on this desktop's dispatcher. No client owns a kernel.
internal sealed partial class Coordinator : IDisposable
{
    internal readonly Connection Link=new();
    internal readonly List<PersonalNode> Nodes=[];
    internal readonly List<LocalNode> Records=[];
    internal readonly string Instance=Request.Id();
    internal int Selected=-1,PrivateSelected=-1,Version,Generation,Port;
    internal bool Lab;
    internal Block[] Rules=[];
    internal LocalStore? Store;
    internal ExplicitPolicy Policy=null!;
    AppPolicy appPolicy=null!;
    internal string Last="offline";
    internal Func<bool> CanManage=()=>true;
    internal Action? Changed;
    internal Func<bool> ConfirmEmergency=()=>false;
    internal bool Attached=>Store!=null;
    internal bool Busy=>writing||Link.Busy||Link.Stopping;
    internal bool Editing;
    readonly CancellationTokenSource lifetime=new();
    Task? listener;
    int[] available=[];
    internal void Attach(DshProxy.Core.Policy source,bool lab){
        Policy=new(source,lab);appPolicy=new(source,lab);
        Store=new(lab);Reload();Listen(lab);
    }
    void Reload(){
        var s=Store!;
        Version=s.Book.Head;Last=s.State;
        Replace(s.Items,s.Profile.General,s.Profile.Dedicated);
        if(s.Missing!=0){
            if(Id(Selected)!=s.Profile.General)Selected=-1;
            if(Id(PrivateSelected)!=s.Profile.Dedicated)PrivateSelected=-1;
        }
        Rules=s.Profile.Rules;Port=s.Profile.Port;
        available=s.Available();
    }
    void Replace(IEnumerable<LocalNode> items,string? g,string? ai){
        var rows=items.ToArray();
        Records.Clear(); Records.AddRange(rows);Nodes.Clear();Nodes.AddRange(rows.Select(x=>x.Value));
        Selected=Records.FindIndex(x=>!x.Dedicated&&x.Id==g);
        if(Selected<0)Selected=Records.FindIndex(x=>!x.Dedicated);
        PrivateSelected=Records.FindIndex(x=>x.Dedicated&&x.Id==ai);
        if(PrivateSelected<0)PrivateSelected=Records.FindIndex(x=>x.Dedicated);
    }
    internal void Listen(bool lab){
        Lab=lab;
        var dispatcher=Dispatcher.CurrentDispatcher;
        listener=Task.Run(()=>LocalBus.Listen(lab,(q,c)=>dispatcher.InvokeAsync(()=>Handle(q,c)).Task.Unwrap(),lifetime.Token));
    }
    internal string Answer(Request q,string code,object? data=null,bool ok=true)
        =>Request.Reply(q,code,data,Instance,Version,Generation,Lab?"loopback":"v2",ok);
    internal string? Id(int n)=>n<0||n>=Nodes.Count?null:n<Records.Count?Records[n].Id:"N"+(n+1);
    internal static LocalNode New(PersonalNode node,bool dedicated,bool save,string? stable=null)
        =>new(stable??"n"+Request.Id()[..14],Request.Id(),dedicated,save,node);
    void Save(IReadOnlyList<LocalNode> rows,string? g,string? ai,int port,Block[] rules,string op,bool verified){
        if(rows.Count>32 || rows.Select(x=>x.Value.Name).Distinct(StringComparer.OrdinalIgnoreCase).Count()!=rows.Count ||
            rows.Select(x=>x.Id).Distinct().Count()!=rows.Count||rows.Select(x=>x.Value.Variant()).Distinct().Count()!=rows.Count||rules.Any(b=>!Policy.Accept(b)))throw new InvalidDataException();
        Link.Gateway?.CancelCurl();
        Version=Store!.Commit(Version,rows,g,ai,port,rules,op,verified);
        if(port!=Port)Link.RevokeStandard();
        Replace(rows,g,ai);Port=port;Rules=rules;available=Store.Available();
        if(Link.Gateway is {} gate){
            gate.Blocks=rules;
            if(gate.Standard?.Permit?.RetireIfUnsafe(rules)==true)Link.RevokeStandard();
            else gate.Standard?.Filter(rules);
            gate.Edge?.Grant.Filter(rules);
            gate.Applications?.Filter(rules);
        }
        Batch=null;Last=Link.Active?"committed":"saved_offline";
    }
    internal bool Edit(List<LocalNode> rows,string? general,string? dedicated,int port){
        if(Busy||Link.Active||Store!.Blocked)return false;
        try{Save(rows,general,dedicated,port,Rules,Request.Id(),false);Changed?.Invoke();return true;}
        catch{Last="save_failed";return false;}
    }
    internal bool RotateEntry(){
        if(Busy||Editing||Link.Active||Store==null||Store.Blocked||Store.Missing!=0||Port==0||!Records.Any(n=>n.Remember))return false;
        try{
            Version=Store.Commit(Version,Records,Id(Selected),Id(PrivateSelected),Port,Rules,Request.Id(),rotate:true);
            available=Store.Available();Batch=null;Revoke();Last="rotated";Changed?.Invoke();return true;
        }catch{Last="save_failed";return false;}
    }
    internal bool ImportSevenLab(){
        if(!Lab||Busy||Editing||Link.Active||Version!=0||Records.Count!=0||Store==null)return false;
        try{Store.ImportSevenLab(Policy);Reload();Batch=null;Revoke();Last="saved_offline";Changed?.Invoke();return true;}
        catch{return false;}
    }
    internal bool ImportPrevious(bool nineteen=false){
        if(Busy||Editing||Link.Active||Version!=0||Records.Count!=0||Store==null)return false;
        try{
            if(nineteen)Store.ImportNineteen(Policy);
            else Store.ImportPrevious(Policy);
            Reload();Batch=null;Revoke();Last="saved_offline";Changed?.Invoke();return true;
        }
        catch{return false;}
    }
    internal bool Recover(){
        if(Busy||Link.Active)return false;
        try{Store!.Recover();Reload();Batch=null;Revoke();Last="restored_offline";return true;}
        catch{Last="no_valid_revision";return false;}
    }
    internal sealed record ImportBatch(string Id,int Version,LocalNode[] Nodes,long Until);
    internal ImportBatch? Batch;
    internal bool Stage(IReadOnlyList<ImportRow> rows,int[] selected,bool remember=true){
        if(Busy||Link.Active||selected.Length<1||selected.Length+Nodes.Count>32||selected.Distinct().Count()!=selected.Length)return false;
        var candidates=rows.Where(r=>selected.Contains(r.Index)&&r.Code=="ok"&&r.Node!=null).ToArray();
        if(candidates.Length!=selected.Length)return false;
        var combined=Nodes.Concat(candidates.Select(x=>x.Node!)).ToArray();
        if(combined.Select(x=>x.Name).Distinct(StringComparer.OrdinalIgnoreCase).Count()!=combined.Length||
           combined.Select(x=>x.Variant()).Distinct().Count()!=combined.Length)return false;
        Batch=new(Request.Id(),Version,candidates.Select(r=>New(r.Node!,r.Dedicated,remember)).ToArray(),Environment.TickCount64+300000);
        return true;
    }
    internal bool Import(string id){
        if(Batch is not {} batch||batch.Id!=id||batch.Version!=Version||Environment.TickCount64>=batch.Until)return false;
        return Edit([..Records,..batch.Nodes],Id(Selected),Id(PrivateSelected),Port);
    }
    internal void Prepare(){
        if(PrivateSelected<0&&Records.Any(x=>x.Dedicated))throw new InvalidDataException();
        if(Lab!=(Link.Station!=null)||Lab&&Link.Station?.Ports==null)throw new InvalidDataException();
        Link.AppKey=Store!.EntryCredential(Port);
        Link.Layout=new(Policy,Records.Select((x,i)=>x.Dedicated?i:-1).Where(i=>i>=0).ToArray(),PrivateSelected,Port,Rules,Link.Station?.Ports);
    }
    string? cancellationSource;
    void CancelOperation(string source){
        if(cancel==null||cancel.IsCancellationRequested)return;
        cancellationSource=source;cancel.Cancel();
    }
    internal void Interrupt(){
        epoch++;grant=null;
        CancelOperation("disconnect");
        if(Link.Active)_=Link.Stop();
    }
    internal void Revoke(){
        _=Link.CloseEdge();
        Link.RevokeStandard();
        Link.Gateway?.CancelCurl();
        Link.Gateway?.Applications?.RevokeAll();
        grant=null;plans.Clear();epoch++;
        if(writing){
            CancelOperation("user_revoke");
            if(!measuring&&(!switching||!Link.CancelGeneral()))_=Link.Stop();
        }
        Changed?.Invoke();
    }
    internal async Task Disconnect(){
        Interrupt();plans.Clear();await Link.Stop();Last="disconnected";Changed?.Invoke();
    }
    internal async Task<string> Desktop(string action,int idx=-1){
        var q=new Request("plan",Request.Id(),Version,action,idx<0?null:Records[idx].Dedicated?"dedicated":"general",Id(idx));
        var caller=new Caller("desktop",Environment.ProcessId,0);
        var preview=Preview(q,caller,out var plan);
        if(plan==null)return preview;
        if(!Approve(plan.Id,"desktop"))return Answer(q,"denied",ok:false);
        return await Handle(new Request("apply",Request.Id(),Plan:plan.Id),caller);
    }
    internal string? LastOperation;
    bool ClientReady(){
        try{return Attached&&Store?.Blocked==false&&CanManage()&&!Busy&&!Editing&&
            Link.Gateway is {} gate&&gate.Blocks==Rules&&Link.Layout?.Policy==Policy&&(gate.Open||gate.AiOpen)&&
            Link.Core?.Intact()==true&&Wire.Owner(gate.Port)==Environment.ProcessId;}
        catch{return false;}
    }
    object Status()=>new{
        edge=Link.EdgeStatus(),standard=Link.StandardStatus(),
        sessionClient=new{scope="opt_in_dotnet_https_443",stack="SocketsHttpHandler",mode="per_connection",
            available=ClientReady(),
            credential=Port!=0&&Records.Any(n=>n.Remember)?"fixed_revocable":"session",
            availabilityBasis="local_session_only",changedPort="reauthenticate",installedClients="unknown",native="application_socket",fallback=false,
            systemProxy=false,cache="no_reuse",existing="in_flight_may_finish",userAgent="application_only"},
        httpCare=EntryCare.Describe(false,false,Port!=0&&Records.Any(n=>n.Remember)),
        entryAuth=Port!=0&&Records.Any(n=>n.Remember)?"fixed_revocable":"session",
        entryIssue=Link.PortConflict&&Port==Link.Layout?.Port?"port_in_use":null,
        mode=!CanManage()?"inactive_view":Lab?"synthetic":"personal",active=Link.Active,busy=Busy,
        paths=Link.Paths(),entry=Link.Gateway?.Port,coexistence=Link.Gateway?.Coexist.Status(),cores=Link.Core==null?0:1,scope="explicit_https_connect_443",last=Last,
        failureScope=Link.FailureScope,recovery=Link.Isolated?"select_verified_general":Link.FailureScope=="whole_session"?"reconnect":null,
        selected=Id(Selected),general=Id(Link.Ready),dedicated=Id(Link.Dedicated),configuredDedicated=Id(PrivateSelected),
        verified=Id(Link.Current),verifiedAt=Link.VerifiedAt,dedicatedVerifiedAt=Link.AiVerifiedAt,
        dedicatedError=Link.DedicatedError,aiReady=Link.Gateway?.AiOpen??false,
        generalReady=Link.Gateway?.Open??false,proof=Link.VerifiedAt==null&&Link.AiVerifiedAt==null?"unknown":Lab?"target_challenge":"reachability_only",exitIndependentlyVerified=false,
        storage=Store?.State,missing=Store?.Missing,recoverable=available,lastVerified=Store?.Book.LastVerified,
        lastOperation=LastOperation,interrupted=Store?.Interrupted,ruleCount=Rules.Length};
    bool Verified(int i){
        DateTimeOffset? receipt=i==Link.Current?Link.VerifiedAt:i==Link.Dedicated?Link.AiVerifiedAt:null;
        return receipt!=null&&PathEvidence.Probe((long)(DateTimeOffset.UtcNow-receipt.Value).TotalMilliseconds)=="recent";
    }
    object ListNodes()=>new{
        nodes=Records.Select((x,i)=>new{id=x.Id,alias=Lab?x.Id:"节点 "+(i+1),group=x.Dedicated?"dedicated":"general",
            scope=x.Remember?"device":"session",trust=x.Value.Trust,addressFamily=x.Value.Family,
            compatibility=x.Value.Profile.Custom?"explicit_profile":"default",downMbps=x.Value.Profile.Down,
            exitFamily="unknown",sameExit=(bool?)null,upstream=Verified(i)?"recent_probe":"unknown",
            verifiedTrust=Verified(i)?x.Value.Trust:"unknown",profileEffect="unknown"}).ToArray(),
        import=Batch is {} b&&b.Until>Environment.TickCount64?new{batch=b.Id,count=b.Nodes.Length,ai=b.Nodes.Count(x=>x.Dedicated)}:null};
    AppRoute ApplicationPath(string? host){
        var gate=Link.Gateway;
        var want=appPolicy.Decide(host,Rules,true,true);
        bool live=false;
        if(Attached&&!Store!.Blocked&&CanManage()&&!Busy&&!Editing&&gate!=null&&
            Link.Layout?.Policy==Policy&&gate.Blocks==Rules){
            try{live=Link.Core?.Intact()==true&&Wire.Owner(gate.Port)==Environment.ProcessId;}
            catch{ /* No independent session identity. */ }
        }
        string action="reject",reason=want.Rule;
        if(want.Action!="reject"){
            if(!live)reason="session_unavailable";
            else{
                var actual=appPolicy.Decide(host,Rules,gate!.Open&&gate.General==Link.Ready&&Link.Ready>=0,
                    gate.AiOpen&&gate.Ai==Link.Dedicated&&Link.Dedicated>=0);
                action=actual.Action;
                reason=action switch{
                    "native"=>"native_rule","dedicated"=>"protected_only",
                    "general" when actual.Rule=="default"=>"unknown_via_general",
                    "general"=>"general_rule",_=>actual.Rule};
            }
        }
        return new(action,want.Rule,want.Category,reason,want.Action,appPolicy.Revision,Link.Serial,
            action is "dedicated" or "general"?gate!.Port:null,
            action=="dedicated"?Id(Link.Dedicated):action=="general"?Id(Link.Ready):null);
    }
    string Explain(Request q){
        var name=q.Domain switch{"codex"=>"api.openai.com","chatgpt"=>"chatgpt.com","steam"=>"store.steampowered.com",_=>q.Domain};
        var expected=Policy.Decide(name,Rules,PrivateSelected>=0);
        var active=Policy.Decide(name,Rules,Link.Gateway?.AiOpen==true);
        var ai=name!=null&&Policy.IsPrivate(name);
        bool ready=ai?Link.Gateway?.AiOpen==true:Link.Gateway?.Open==true;
        var result=Link.Gateway==null?"not_running":active.Action=="reject"||!ready?"reject":active.Action;
        var decision=ApplicationPath(name);
        var standard=new{action=Link.Gateway?.Standard==null?"disabled":decision.Action=="native"?"relay":decision.Action,
            decision.Rule,decision.Reason,native=false,fallback=false,observed="unknown"};
        var edge=new{action=Link.Gateway?.Edge?.Attached!=true?"disabled":decision.Action=="native"?"relay":decision.Action,
            decision.Rule,decision.Reason,native=false,fallback=false,observed="unknown"};
        return Answer(q,"ok",new{application=decision,standard,edge,expected,effective=result,rule=active.Rule,selected=result is "general" or "dedicated"?Id(ai?Link.Dedicated:Link.Ready):null,
            ruleVersion=Version,scope="explicit_connect",evidence="offline_explanation",observedTarget="unknown",
            reason="no_browsing_history",groupVerifiedAt=result=="reject"?null:ai?Link.AiVerifiedAt:Link.VerifiedAt});
    }
    internal async Task<string> Handle(Request q,Caller caller){
        if(lifetime.IsCancellationRequested)return Answer(q,"stopped",ok:false);
        if(caller.Channel=="application"||q.Method=="application_route"){
            if(!SessionQuery.Valid(q,caller,Link.Gateway?.Password)||
               Lab&&Link.Station?.Application?.Client!=caller.Pid)
                return Answer(q,"access_denied",ok:false);
            if(Lab){
                var origin=Link.Station!.Application!;
                return Answer(q,"ok",new{application=ApplicationPath(q.Domain),origin.NativePort,origin.PublicCert});
            }
            return Answer(q,"ok",new{application=ApplicationPath(q.Domain)});
        }
        if(q.Path!=null&&q.Method is not ("plan" or "probe"))return Answer(q,"invalid_path",ok:false);
        if(caller.Channel=="mcp"&&LatestBridge!=caller){
            LatestBridge=caller;
            if(Latest!=null&&!Busy)Changed?.Invoke();
        }
        try{
            switch(q.Method){
                case "status":return Answer(q,"ok",Status());
                case "nodes":return Answer(q,"ok",ListNodes());
                case "metrics":return Answer(q,"ok",new{edge=Link.EdgeStatus(),standard=Link.StandardStatus(),paths=Link.Paths(),coexistence=Link.Gateway?.Coexist.Metrics(),traffic=Link.Gateway?.Meter.Snapshot(Id,Link.Ready,Link.Dedicated),probe=measurement,otherApps="unknown"});
                case "explain" when q.Domain!=null:return Explain(q);
                case "plan":return Preview(q,caller,out _);
                case "apply":case "rollback":case "probe":return await Apply(q,caller);
                case "operation" when q.Operation!=null:return Lookup(q);
                case "emergency" when caller.Channel=="cli":
                    if(!ConfirmEmergency())return Answer(q,"denied",ok:false);
                    Link.RevokeStandard();await Disconnect();return Answer(q,"disconnected");
                default:return Answer(q,"unsupported",ok:false);
            }
        }catch{return Answer(q,"invalid",ok:false);}
    }
    public void Dispose(){_=Link.CloseEdge();Link.RevokeStandard();lifetime.Cancel();CancelOperation("shutdown");grant=null;plans.Clear();Store?.Dispose();}
}
