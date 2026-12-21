using System.IO;
using DshProxy.Core;
namespace DshProxy.Desktop.Proxy;

// Called on the desktop dispatcher. One operation owns a session. Disconnect invalidates its generation first.
internal enum Inject { None, LostSelection, LostTarget, LostBoth, LostShared, BeforeSelect, LateProof }
internal sealed partial class Connection
{
    internal SwitchCore? Core {get;private set;}
    internal EntryGate? Gateway {get;private set;}
    internal int Current{get;private set;}=-1;
    internal int Candidate{get;private set;}=-1;
    internal int Ready{get;private set;}=-1;
    internal int Serial{get;private set;}
    internal bool Active=>Core!=null||Busy||Stopping;
    internal bool Busy=>work!=null;
    internal bool Stopping{get;private set;}
    internal bool Clean{get;private set;}=true;
    internal string Message{get;private set;}="";
    internal string? AppKey;
    internal bool PortConflict{get;private set;}
    internal string Confirmed{get;private set;}="";
    internal string Stage{get;private set;}="";
    internal event Action? Changed;
    internal event Action? CoexistenceChanged;
    internal Action<string>? Trace;
    internal LoopStation? Station;
    internal Routing? Layout{get;set;}
    internal bool Isolated {get;private set;}
    internal string? FailureScope{get;private set;}
    internal int Dedicated {get;private set;}=-1;
    internal DateTimeOffset? VerifiedAt{get;private set;}
    internal DateTimeOffset? AiVerifiedAt{get;private set;}
    internal string? DedicatedError{get;private set;}
    internal Inject Fault;
    internal TaskCompletionSource? InFlight {get;set;}
    internal TaskCompletionSource? Continue {get;set;}
    internal bool Hold{get;set;}
    internal bool LoseDedicated {get;set;}
    internal async Task CheckDedicated(int idx,CancellationToken ct){
        var gate=Gateway!;
        gate.AiOpen=false;AiVerifiedAt=null;DedicatedError=null;
        try{
            await Core!.Select(idx,false,ct,true);
            gate.PrivateWindow=new();gate.Ai=Dedicated=idx;
            if(Station!=null){
                using var tunnel=await gate.Probe(ct,ExplicitPolicy.Private);
                await Station.Exchange(tunnel,idx,ct,LoseDedicated);
            }else await Core.VerifyAi(ct);
            AiVerifiedAt=DateTimeOffset.UtcNow;
            ct.ThrowIfCancellationRequested();
            gate.AiOpen=true;
        }catch when(!ct.IsCancellationRequested){
            var proof=Station==null?"":Core!.OwnerProcess.Log;
            DedicatedError=LoseDedicated?"lost_receipt":proof.Contains("unknown authority")?"trust_unknown":
                proof.Contains("x509")?"certificate_rejected":"upstream_failed";
            Dedicated=-1;gate.Ai=-1;gate.AiOpen=false;
        }
    }
    bool pauseGeneral;
    internal bool CancelGeneral(){
        if(!Busy||Stopping||Dedicated<0||Gateway is not {AiOpen:true} gate)return false;
        gate.Open=false;pauseGeneral=true;work!.Cancel();return true;
    }
    // No new general tunnel until a separately authorized choice is verified.
    async Task<bool> KeepDedicated(int generation,Inject failure,CancellationToken ct,bool localOnly=false){
        var core=Core;var gate=Gateway;int ai=Dedicated;
        if(core==null||gate==null||ai<0||!gate.AiOpen||AiVerifiedAt==null)return false;
        gate.Open=false;
        Current=-1;Confirmed="";VerifiedAt=null;Candidate=-1;
        using var timeout=CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(6000);
        var token=timeout.Token;
        bool Same()=>generation==Serial&&!Stopping&&Core==core&&Gateway==gate&&core.Intact()&&
            Wire.Owner(gate.Port)==Environment.ProcessId&&core.Routing?.Ai==ai&&gate.Ai==ai&&gate.AiOpen;
        try{
            if(!Same())return false;
            int general=await core.ReadGroup(false,token);
            int dedicated=await core.ReadGroup(true,token);
            if(failure==Inject.LostShared)dedicated=-1; // isolated test of inconsistent authenticated readback
            if(!Same()||dedicated!=ai||general<0||general>=core.Count||core.Routing!.Dedicated.Contains(general))return false;
            Ready=general;
            Update("正在核对 AI 专用线路");
            if(localOnly){
                // Cold start already spent its target budget. Revocation authorizes no new target.
                if(PathEvidence.Probe((long)(DateTimeOffset.UtcNow-AiVerifiedAt!.Value).TotalMilliseconds)!="recent")return false;
            }else if(Station!=null){
                using var conn=await gate.Probe(token,ExplicitPolicy.Private);
                var receipt=await Station.Exchange(conn,ai,token);Trace?.Invoke("independent AI health "+receipt);
            }else await core.VerifyAi(token);
            if(!Same()||await core.ReadGroup(true,token)!=ai||!Same()||token.IsCancellationRequested)return false;
            Isolated=true;FailureScope="general";if(!localOnly)AiVerifiedAt=DateTimeOffset.UtcNow;
            Message="普通线路验证失败，已暂停普通新连接。AI 专用线路可用。请选择其他通用节点恢复。";
            if(pauseGeneral)Message="已撤销普通线路切换，普通新连接暂停。AI 专用入口保留。";
            Update("仅 AI 专用入口开放");
            return true;
        }catch{return false;}
    }
    internal TaskCompletionSource? Delay{get;set;}
    CancellationTokenSource? work;
    TaskCompletionSource? finished;
    Task? ending;
    void Update(string stage){
        Stage=stage;
        Trace?.Invoke($"op={Serial} selected={Ready} candidate={Candidate} confirmed={Current} {stage}");
        Changed?.Invoke();
    }
    void Check(int generation,CancellationToken ct){
        ct.ThrowIfCancellationRequested();
        if(generation!=Serial||Stopping)throw new OperationCanceledException();
        if(Core?.OwnerProcess.Same()!=true)throw new LineFailure("独立内核已退出。本次入口已关闭，请重新连接。");
    }
    async Task Apply(int idx,int generation,bool validate,Inject failure,CancellationToken ct){
        var core=Core!;var gate=Gateway!;
        Candidate=idx;gate.Open=false;
        Update("正在选择线路");
        if(failure==Inject.BeforeSelect)await Delay!.Task.WaitAsync(ct);
        using var limit=CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(TimeSpan.FromSeconds(Station==null?14:6));
        try{await core.Select(idx,failure==Inject.LostSelection,limit.Token);}
        catch when(!ct.IsCancellationRequested){throw new LineFailure("没有收到可靠的线路选择结果。请核对内核后重试。");}
        Check(generation,ct);
        Ready=idx;gate.OrdinaryWindow=new();gate.General=idx;Current=-1;Confirmed="";VerifiedAt=null;
        if(InFlight!=null&&Continue!=null){InFlight.TrySetResult();await Continue.Task.WaitAsync(ct);Check(generation,ct);}
        if(validate){
            Update("正在验证线路");
            try{
                string proof;
                if(Station!=null){
                    proof=await Station.Verify(gate,idx,limit.Token,failure is Inject.LostTarget or Inject.LostBoth or Inject.LostShared);
                }else{
                    await ClientWire.CheckTarget(gate,limit.Token);
                    proof="example.com 可达，出口未独立确认";
                }
                if(failure==Inject.LateProof){Update("等待迟到的验证结果");await Delay!.Task;}
                Check(generation,ct);
                Confirmed=$"{DateTime.Now:HH:mm:ss}  ·  {proof}";Current=idx;VerifiedAt=DateTimeOffset.UtcNow;
            }catch(Exception e) when(!ct.IsCancellationRequested){
                if(Station!=null)Trace?.Invoke("fixture "+gate.LastStep+" "+e.GetType().Name+" client="+core.OwnerProcess.Log+" server="+Station.Trace);
                throw new LineFailure("没有取得有效的目标响应。请核对服务器、认证、证书名称和目标可用性。");
            }
        }
        Check(generation,ct);
        Candidate=-1;gate.Open=!Hold;Isolated=false;FailureScope=null;
        Update(validate?(Station==null?"目标可达":"本机线路已验证"):"入口已就绪，线路待验证");
    }
    internal async Task Start(IReadOnlyList<PersonalNode> nodes,int idx,bool verify){
        if(Busy||Stopping||idx<0||idx>=nodes.Count)return;
        var sync=SynchronizationContext.Current!;
        bool wasActive=Core!=null;pauseGeneral=false;PortConflict=false;
        Gateway?.CancelCurl();
        int generation=++Serial,previous=Current;
        var action=Fault;Fault=Inject.None;
        var done=finished=new(TaskCreationOptions.RunContinuationsAsynchronously);
        using var cancellation=work=new();
        var ct=cancellation.Token;
        Message="";Candidate=idx;Clean=false;
        System.Net.Sockets.TcpListener? reserved=null;
        try{
            if(Core==null){
                // Bind once, before creating a child. A busy fixed port must
                // leave the other instance alone. Never probe then rebind.
                reserved=EntryGate.Reserve(Layout?.Port??0);
                Update("正在核验内核");
                var lines=Station?.Lines.ToArray()??nodes.Select(x=>new Upstream{Label=x.Name,Node=x}).ToArray();
                var core=Core=new SwitchCore();
                core.OwnerProcess.Lost+=()=>sync.Post(_=>{
                    if(Core==core&&!Stopping)_=Stop("独立内核意外退出，入口已停止。请检查文件后重试。");
                },null);
                using var launch=CancellationTokenSource.CreateLinkedTokenSource(ct);
                launch.CancelAfter(TimeSpan.FromSeconds(12));
                await core.Start(lines,Station?.Port??0,launch.Token,Layout);
                Check(generation,ct);
                Gateway=new(reserved,core,Station?.Port??0,()=>sync.Post(_=>{
                    if(Core==core&&!Stopping)CoexistenceChanged?.Invoke();
                },null),Layout?.Policy.Test==true,AppKey);
                reserved=null; // the gate now owns this exact listener
                if(Layout is {Ai:>=0} layout){
                    using var sub=CancellationTokenSource.CreateLinkedTokenSource(launch.Token);
                    sub.CancelAfter(4500);
                    try{await CheckDedicated(layout.Ai,sub.Token);}
                    catch(OperationCanceledException)when(!ct.IsCancellationRequested){DedicatedError="unavailable";Dedicated=-1;Gateway.AiOpen=false;}
                    Check(generation,ct);
                }
                Update("入口已就绪");
            }
            await Apply(idx,generation,verify||Ready>=0,action,ct);
        }catch when(ct.IsCancellationRequested){
            if(pauseGeneral&&!Stopping){
                if(await KeepDedicated(generation,Inject.None,CancellationToken.None,true))return;
                if(!Stopping){FailureScope="whole_session";await Release();Update("未连接");}
            }
        }
        catch(Exception error){
            PortConflict=error is EntryOccupied;
            string issue=error is LineFailure or EntryOccupied?error.Message:"无法建立独立入口。检查本机目录写入权限和端口后重试。";
            if(previous>=0 && Gateway!=null && !ct.IsCancellationRequested){
                Update("正在恢复上一条线路");
                try{
                    await Apply(previous,generation,true,action is Inject.LostBoth or Inject.LostShared?Inject.LostTarget:Inject.None,ct);
                    Message="切换未完成，已重新验证并恢复上一条线路。"+issue;
                    return;
                }catch when(ct.IsCancellationRequested){return;}
                catch{issue="新旧线路均未通过验证，本次入口已关闭。请检查节点后重试。";}
            }
            if(!ct.IsCancellationRequested){
                if(await KeepDedicated(generation,action,ct,!wasActive))return;
                if(ct.IsCancellationRequested)return;
                FailureScope="whole_session";Message=issue;await Release();Update("未连接");
            }
        }finally{
            reserved?.Stop();RefreshStandard();work=null;done.TrySetResult();Changed?.Invoke();
        }
    }
    async Task Release(){
        await CloseEdge();
        if(Standard?.Persistent!=true)RevokeStandard();
        var gate=Gateway;var core=Core;Gateway=null;Core=null;AppKey=null;
        Isolated=false;Current=Ready=Candidate=Dedicated=-1;Confirmed="";VerifiedAt=AiVerifiedAt=null;DedicatedError=null;
        Clean=true;
        try{if(gate!=null)await gate.Stop();}
        catch{Clean=false;}
        try{
            core?.Dispose();
            Clean&=(core==null || (core.Control==0 ? core.OwnerProcess.Clean : core.Clean)) && (gate==null||Wire.Owner(gate.Port)==0);
        }catch{Clean=false;}
        if(!Clean)Message="清理结果尚未确认。请关闭试用应用，并查看离线恢复说明。";
    }
    internal Task Stop(string reason="入口已关闭。请在试用应用中取消临时代理，或关闭该应用。"){
        if(Stopping)return ending??Task.CompletedTask;
        if(!Active)return Task.CompletedTask;
        FailureScope=reason.Contains("意外退出")?"whole_session":null;
        Gateway?.CancelCurl();
        Stopping=true;Serial++;Message=reason;
        _=CloseEdge();
        if(Gateway!=null)Gateway.Open=Gateway.AiOpen=false;
        work?.Cancel();
        Update("正在断开");
        return ending=End();
    }
    async Task End(){
        if(finished!=null)await finished.Task;
        await Release();Stopping=false;Update("未连接");
    }
}
