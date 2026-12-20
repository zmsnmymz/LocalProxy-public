using DshProxy.Core;
using DshProxy.Desktop.Proxy;
using System.Diagnostics;
using System.IO;
using System.Text.Json;
using static DshProxy.Desktop.Proxy.Wire;

namespace DshProxy.Desktop;
public partial class Shell
{
    async Task VerifyPaths(){
        var ct=reviewToken;
        using var bridge=await Bridge();
        async Task Frame(string id,string traffic,string probe,bool open,bool dedicated){
            var a=Body(await Cli("status")).GetProperty("paths");
            var b=Body(await Tool(bridge,"status",new{})).GetProperty("paths");
            Require(a.GetRawText()==b.GetRawText()&&a.GetProperty("listening").GetBoolean());
            var g=a.GetProperty("general");
            Require(Value(g,"traffic")==traffic&&Value(g,"target")==probe&&g.GetProperty("accepting").GetBoolean()==open&&
                a.GetProperty("dedicated").GetProperty("accepting").GetBoolean()==dedicated);
            RefreshEvidence();
            Require(evidenceText?.Text.Contains(PathEvidence.Describe(traffic))==true);
            Note($"PASS path {id} listener=true traffic={traffic} target={probe} general={open} ai={dedicated}");
        }
        async Task NoReply(string label,LoopStation station,string expected,string target){
            var gate=link.Gateway!;
            int count=station.Hits;
            using(var client=await App13(gate,ExplicitPolicy.Ordinary)){
                using var timeout=CancellationTokenSource.CreateLinkedTokenSource(ct);
                timeout.CancelAfter(8800);
                try{
                    await Send(client.GetStream(),SwitchCore.RandomHex()+"\n",timeout.Token);
                    Require(await client.GetStream().ReadAsync(new byte[16],timeout.Token)==0);
                }catch(OperationCanceledException)when(!ct.IsCancellationRequested){}
                catch(IOException){}
            }
            await Eventually(()=>link.Paths().General.Traffic==expected);
            Require(station.Hits==count);
            Note($"PASS tunnel {label} connect=200 signedDelta=0 inferredCause=unknown");
            await Frame(label,expected,target,true,false);
        }
        try{
            using(var healthy=await Lines13(("G1",""))){
                await manager.Desktop("connect");
                var gate=link.Gateway!;
                using var idle=await App13(gate,ExplicitPolicy.Ordinary);
                await Task.Delay(8200,ct);await Frame("idle","unknown","recent",true,false);
                await healthy.Exchange(idle,0,ct);
                await Frame("reply","response_seen","recent",true,false);
                var info=Body(await Cli("explain","--domain","codex"));
                Require(info.GetProperty("groupVerifiedAt").ValueKind==JsonValueKind.Null);
                healthy.DropProbe=true;
                string plan=await PreviewAction("probe","--group","general","--node","G1");
                Code(await Commit(plan,"isolated-probe","probe"),"probe_failed");
                await healthy.Exchange(idle,0,ct);
                await Frame("target-only","response_seen","recent",true,false);
                healthy.Fail(0);
                await NoReply("upstream-exit",healthy,"mixed","recent");
                await manager.Disconnect();
            }
            foreach(string fault in new[]{"password","name"}){
                using var bad=await Lines13(("G1",fault));
                // Reproduce an explicitly unverified, listener-only desktop start.
                manager.Prepare();await link.Start(manager.Nodes,0,false);
                Require(link.Current==-1&&link.Gateway!.Open);
                await NoReply(fault,bad,"no_reply","unknown");
                await manager.Disconnect();
                var failed=await manager.Desktop("connect");
                Require(!link.Active&&failed.Contains("connect_failed")&&bad.Hits==0);
                Note("PASS verified attempt rejected "+fault+" noSignedResponse=true");
            }
            using(var cold=await Lines13(("G1","password"),("G2",""),("AI1",""))){
                string result=await manager.Desktop("connect");
                Require(result.Contains("general_unavailable")&&link.Isolated&&link.Current==-1);
                await Frame("cold","unknown","unknown",false,true);
                var gate=link.Gateway!;
                using var held=await App13(gate,ExplicitPolicy.Private);
                await cold.Exchange(held,2,ct);await cold.Separate(gate,2,ct,ExplicitPolicy.Private);
                await RequestDenied(gate,"ordinary.invalid:443",503,gate.Basic,ct);
                Code(await Commit(await SwitchPlan("G2"),"cold-restore"),"committed");
                await cold.Exchange(held,2,ct);await cold.Separate(gate,1,ct);
                Note("PASS cold AI held+fresh then general restored");
                var preview=Body(await Cli("plan","--version",manager.Version.ToString(),"--action","select","--group","general","--node","G1"));
                Require(Value(preview,"cancelImpact")=="pause_general_or_stop_all");
                link.InFlight=new(TaskCreationOptions.RunContinuationsAsynchronously);
                link.Continue=new(TaskCreationOptions.RunContinuationsAsynchronously);
                var running=Commit(Value(preview,"plan"),"cancel-general");
                await link.InFlight.Task.WaitAsync(ct);
                var sw=Stopwatch.StartNew();await cold.Exchange(held,2,ct);
                int count=cold.Hits;manager.Revoke();link.Continue.TrySetResult();
                Code(await running,"cancelled");
                Require(link.Gateway==gate&&link.Isolated&&gate.AiOpen&&!gate.Open&&cold.Hits==count);
                await cold.Exchange(held,2,ct);await cold.Separate(gate,2,ct,ExplicitPolicy.Private);
                Note($"PASS revoke AI held+fresh generalPaused=true additionalProbe=0 exerciseMs={sw.ElapsedMilliseconds}");
                await manager.Disconnect();
                Require(!gate.Open&&!gate.AiOpen&&link.Clean);
            }
        }finally{await EndBridge(bridge);}
    }
}
