using System.Diagnostics;
using System.Text.Json;
using DshProxy.Core;
using DshProxy.Desktop.Proxy;
using static DshProxy.Desktop.Proxy.Wire;
using Coordinator=DshProxy.Desktop.Proxy.Coordinator;

namespace DshProxy.Desktop;
public partial class Shell
{
    async Task VerifyGroupIsolation(){
        Note("0.23.0 | split failures / owned loopback groups | no live services");
        Require(manager.Lab&&manager.Version==0);
        using var station=new LoopStation();station.Multi();
        foreach(var name in new[]{"G1","G2","AI1","G3"})await station.Add(name,"",reviewToken);
        station.Begin();link.Station=station;link.Trace=Note;
        Require(manager.Edit(station.Lines.Select(x=>Coordinator.New(x.Node,x.Label=="AI1",true,x.Label)).ToList(),"G1","AI1",0));
        await manager.Desktop("connect");
        Require(link.Current==0&&link.Dedicated==2&&link.Gateway!.Open&&link.Gateway.AiOpen);
        var gate=link.Gateway!;var core=link.Core!;
        using var mcp=await Bridge();
        try{
            async Task Both(bool isolated){
                var a=await Cli("status");var b=await Tool(mcp,"status",new{});
                Require(Value(a,"instance")==manager.Instance&&Value(b,"instance")==manager.Instance&&
                    Body(a).GetRawText()==Body(b).GetRawText()&&link.Isolated==isolated);
                if(isolated)Require(Value(Body(b),"failureScope")=="general"&&Value(Body(b),"verified")==null&&
                    !Body(b).GetProperty("generalReady").GetBoolean()&&Body(b).GetProperty("aiReady").GetBoolean());
            }
            await Both(false);
            using var held=await gate.Probe(reviewToken,ExplicitPolicy.Private);
            using var ordinary=await gate.Probe(reviewToken);
            async Task CheckAI(string stage){
                Require(link.Gateway==gate&&link.Core==core&&core.Intact()&&Owner(gate.Port)==Environment.ProcessId&&link.Dedicated==2);
                Note(stage+" AI fresh "+await station.Separate(gate,2,reviewToken,ExplicitPolicy.Private)+" held "+await station.Exchange(held,2,reviewToken));
            }
            Note("initial ordinary "+await station.Exchange(ordinary,0,reviewToken));
            await CheckAI("before");
            int samples=station.Hits;
            var comparison=await PreviewAction("compare","--group","general","--node","G1","--other","G2");
            Code(await Tool(mcp,"probe_nodes",new{plan=comparison,requestId="unapprovedCompare"}),"denied");
            Require(station.Hits==samples&&manager.Approve(comparison,"mcp"));
            var args=new{plan=comparison,requestId="pair07"};
            Code(await Tool(mcp,"probe_nodes",args),"measured");
            Code(await Tool(mcp,"probe_nodes",args),"measured");
            Code(await Tool(mcp,"probe_nodes",new{plan=comparison,requestId="again07"}),"denied");
            Require(station.Hits==samples+2&&link.Current==0&&link.Dedicated==2);
            manager.BetweenSamples=new(TaskCreationOptions.RunContinuationsAsynchronously);
            manager.ContinueSamples=new(TaskCreationOptions.RunContinuationsAsynchronously);
            var shortPlan=await PreviewAction("compare","--group","general","--node","G1","--other","G2");
            var shortRun=Commit(shortPlan,"stopCompare","probe");
            await manager.BetweenSamples.Task.WaitAsync(reviewToken);
            manager.Revoke();manager.ContinueSamples.TrySetResult();Code(await shortRun,"cancelled");
            manager.ContinueSamples=manager.BetweenSamples=null;
            Require(station.Hits==samples+3&&link.Current==0&&link.Dedicated==2&&gate.Open&&gate.AiOpen);
            Note("PASS one pair exactly two requests, replay zero, revocation after one stops second. Selection unchanged");
            await CheckAI("after candidate measurements");
            async Task Attempt(string operation,string expected,Inject fault,bool kill){
                var plan=await SwitchPlan("G2");Require(manager.Approve(plan,"mcp"));
                link.Fault=fault;
                link.InFlight=new(TaskCreationOptions.RunContinuationsAsynchronously);link.Continue=new(TaskCreationOptions.RunContinuationsAsynchronously);
                var result=Tool(mcp,"apply_changes",new{plan,requestId=operation});
                await link.InFlight.Task.WaitAsync(reviewToken);
                try{
                    if(kill){station.Fail(0);station.Fail(1);Note("G1 and G2 self-owned servers terminated. Old ordinary tunnel loses upstream.");}
                    await CheckAI("during "+operation);
                }finally{link.Continue.TrySetResult();}
                Code(await result,expected);link.InFlight=null;link.Continue=null;
                await CheckAI("after "+operation);
            }
            await Attempt("recover1","compensated",Inject.LostTarget,false);
            Require(link.Current==0&&gate.Open);
            Note("PASS compensated ordinary fresh "+await station.Separate(gate,0,reviewToken,ExplicitPolicy.Ordinary)+" held "+await station.Exchange(ordinary,0,reviewToken));
            await Attempt("isolate1","general_unavailable",Inject.LostBoth,false);
            await Both(true);
            Note("PASS no proof, previous ordinary retained separately "+await station.Exchange(ordinary,0,reviewToken));
            await RequestDenied(gate,"ordinary.invalid:443",503,gate.Basic,reviewToken);
            Code(await Commit(await SwitchPlan("G1"),"reset1"),"committed");
            await Attempt("isolate2","general_unavailable",Inject.None,true);
            await Both(true);Nav.SelectedIndex=0;Picture("general-offline");
            Require(link.Current<0&&link.VerifiedAt==null&&link.Ready==0&&gate.AiOpen&&!gate.Open);
            int latest=station.Hits;
            await RequestDenied(gate,"ordinary.invalid:443",503,gate.Basic,reviewToken);
            Require(latest==station.Hits);
            Note("PASS G1 and G2 down, general gate closed, stable core, entry and AI long connection");
            var expired=await SwitchPlan("G2");
            var restore=await SwitchPlan("G3");
            Code(await Cli("apply","--plan",restore,"--requestId","unapproved"),"denied");
            Code(await Commit(restore,"restore3"),"committed");
            Code(await Cli("apply","--plan",expired,"--requestId","late07"),"conflict");
            Require(link.Current==3&&gate.Open&&link.Dedicated==2);
            await Both(false);await CheckAI("restored G3");
            Note("PASS G3 restored "+await station.Separate(gate,3,reviewToken,ExplicitPolicy.Ordinary));
            Picture("general-restored");
            var stale=await SwitchPlan("G1");
            Require(manager.Approve(stale,"cli"));
            core.OwnerProcess.ForceExitForTest();
            await Eventually(()=>!link.Active);
            Require(Owner(gate.Port)==0&&!gate.Open&&!gate.AiOpen);
            var reapply=await Cli("apply","--plan",stale,"--requestId","late-core");
            Require(!reapply.GetProperty("ok").GetBoolean());
            await Both(false);
            Note("PASS owned core exit released both groups, stale approval unusable");
            await manager.Desktop("connect");
            Require(link.Current==3&&link.Dedicated==2);
            var restart=link.Gateway!;
            await manager.Disconnect();
            Require(Owner(restart.Port)==0&&!link.Active&&link.Clean);
            Note("PASS G3 reconnect and explicit full stop");
            await EndBridge(mcp);
        }finally{
            if(!mcp.HasExited)mcp.Kill();
            await manager.Disconnect();station.Dispose();Require(station.Clean);
        }
    }
}
