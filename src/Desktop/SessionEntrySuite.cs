using System.Diagnostics;
using System.IO;
using DshProxy.Desktop.Proxy;
using static DshProxy.Desktop.Proxy.Wire;

namespace DshProxy.Desktop;

public partial class Shell
{
    async Task VerifySessionEntry(){
        Require(manager.Lab&&!link.Active&&manager.Version==0);
        await using var origin=new AppOrigin{AllowRelay=true};
        using var station=await Lines13(("G1",""),("G2",""),("AI1",""));
        station.Application=origin;
        await manager.Desktop("connect");
        var gate=link.Gateway!;
        Require(gate.Open&&gate.AiOpen&&gate.Standard==null&&gate.Edge==null);
        await using var entry=new SessionEntry(link);
        int port=entry.Port;
        var ct=reviewToken;
        Note("SCOPE proxy=https process=private settings=environment credentials=none pac=none tls=privateTrust");
        async Task Ready(SessionClients peer){
            Require(await peer.Line(ct)=="ready");
            Note("READY "+peer.Stack);
        }
        using var node=new SessionClients(entry,origin,captureDir,true);
        using var net=new SessionClients(entry,origin,captureDir,false);
        await Ready(node);await Ready(net);
        string cn=LateName("bilibili.com.invalid"),ai=LateName("ai.invalid"),site=LateName("unknown.invalid"),
            store=LateName("store.steampowered.com.invalid"),download=LateName("steamcontent.com.invalid");
        async Task Sample(string test,SessionClients client,string host,string via,StandardGrant? lease=null,
            Func<Task>? during=null,bool plain=false){
            bool canceled=via=="cancel",ok=via is "G1" or "G2" or "AI1" or "native" or "relay";
            int direct=origin.Native,relay=origin.Relayed,targets=origin.Hits,accepted=origin.Accepted,probe=station.Hits;
            int unknown=entry.Unknown,authenticated=entry.Authenticated,http=entry.Plain,invalid=entry.Malformed;
            int attempts=entry.Identity.Attempts,handshake=entry.Identity.Handshakes,bytes=entry.Identity.Data;
            int g=lease?.General??0,a=lease?.AI??0,d=lease?.Denied??0,l=lease?.Relay??0,control=0;
            if(during!=null){
                origin.Waiting=new(TaskCreationOptions.RunContinuationsAsynchronously);
                origin.Resume=new(TaskCreationOptions.RunContinuationsAsynchronously);
            }
            string q=SwitchCore.RandomHex();
            origin.Client=client.Child.Id;
            var response=client.Get(host,origin.NativePort,q,plain,ct);
            try{
                if(during!=null){
                    var held=origin.Waiting!.Task;
                    Require(await Task.WhenAny(response,held)==held);
                    int start=station.Hits;
                    await during();
                    control=station.Hits-start;
                    if(canceled)await response;
                }
            }finally{
                if(during!=null){
                    origin.Waiting=null;
                    if(canceled)origin.Resume!.TrySetCanceled();else origin.Resume!.TrySetResult();
                }
            }
            string answer=await response;
            origin.Client=0;
            bool signed=ok&&origin.Confirm(q,host,via,answer);
            string result=signed?"ok":answer is "proxy" or "closed" or "http403" or "timeout"?answer:"unexpected";
            int u=entry.Unknown-unknown,auth=entry.Authenticated-authenticated,tls=entry.Identity.Attempts-attempts;
            int payload=entry.Identity.Data-bytes,clear=entry.Plain-http,bad=entry.Malformed-invalid;
            int gen=(lease?.General??0)-g,priv=(lease?.AI??0)-a,local=(lease?.Relay??0)-l,denied=(lease?.Denied??0)-d;
            int n=origin.Hits-targets,native=origin.Native-direct,deliver=origin.Accepted-accepted;
            string actual=deliver==0?"none":origin.LastPeer;
            Note($"APP {test} stack={client.Stack} result={result} clientSockets={client.Connects} unapproved={u} tls={tls} handshake={entry.Identity.Handshakes-handshake} payload={payload} identity={auth} httpDenied={clear} invalid={bad} denied={denied} native={native} relay={local} general={gen} dedicated={priv} target={n} signed={(signed?1:0)} via={actual} control={control} probe={station.Hits-probe-control}");
            Require(!client.Child.HasExited&&station.Hits-probe==control&&entry.Port==port&&
                native==(via=="native"?1:0)&&origin.Relayed-relay==local&&local==(via=="relay"?1:0));
            Require(n==(ok||canceled?1:0)&&deliver==n&&signed==ok&&result!="unexpected"&&result!="timeout");
            Require(gen==(via is "G1" or "G2"?1:0)&&priv==(via=="AI1"||canceled?1:0)&&
                denied==(via=="deny"?1:0)&&bad==0&&clear==(plain?1:0)&&auth==gen+priv+local+denied+clear);
            Require(payload==auth&&tls>=payload&&actual==(canceled?"AI1":ok?via:"none"));
            if(via=="unapproved")Require(u>=1&&tls==0);
            else if(canceled&&client.Stack=="net"){
                // The framework may retry a GET after an in-flight disconnect.
                // Account for every new socket. No second authentication or receipt.
                Require(client.Connects==1+u&&auth==1&&n==1&&tls==1);
            }else Require(u==0);
            if(client.Stack=="net"&&via!="closed")Require(client.Connects==u+tls+native);
            if(via=="untrusted")Require(tls>0&&payload==0);
            if(plain)Require(result=="http403");
        }
        await Sample("before",node,ai,"unapproved");
        var one=entry.Approve(node.Child,node.Job);
        await Sample("first",node,cn,"relay",one);
        await Sample("other",net,site,"unapproved");
        var two=entry.Approve(net.Child,net.Job);
        await Sample("second",net,cn,"relay",two);
        foreach(var (client,lease) in new[]{(node,one),(net,two)}){
            string id=client.Stack;
            await Sample(id+"-native",client,SessionClients.Native,"native",lease);
            await Sample(id+"-http",client,site,"http",lease,plain:true);
            await Sample(id+"-new",client,LateName("unknown.invalid"),"G1",lease);
            await Sample(id+"-ai",client,ai,"AI1",lease);
            await Sample(id+"-download",client,download,"relay",lease);
        }
        async Task Rule(string action,string host,string key){
            Code(await Commit(await PreviewAction(action,"--domain",host,"--kind","exact"),key),"committed");
        }
        await Rule("deny",cn,"local-deny23");
        await Sample("hot-node",node,cn,"deny",one);
        await Sample("hot-net",net,cn,"deny",two);
        await Rule("remove",cn,"local-remove23");
        await Sample("resume",node,cn,"relay",one);
        await Sample("resume-net",net,cn,"relay",two);
        await Sample("old-ai",net,ai,"AI1",two,async()=>{
            await manager.Desktop("select",1);Require(link.Current==1&&link.Gateway==gate);
        });
        await Sample("new-store",node,store,"G2",one);
        await Sample("new-net",net,site,"G2",two);
        using(var sibling=new SessionClients(entry,origin,captureDir,true)){
            await Ready(sibling);
            await Sample("same-image",sibling,ai,"unapproved");
            var fresh=entry.Approve(sibling.Child,sibling.Job);
            await Sample("separate",sibling,site,"G2",fresh);
            await sibling.End(ct);
            await Eventually(()=>entry.Exited==1&&entry.Approved==2);
        }
        await Sample("revoke",node,ai,"cancel",one,()=>{entry.Revoke(one);return Task.CompletedTask;});
        await Sample("after-revoke",node,site,"unapproved");
        await Sample("untouched",net,ai,"AI1",two);
        using(var wrong=new SessionClients(entry,origin,captureDir,true,false)){
            await Ready(wrong);
            var ticket=entry.Approve(wrong.Child,wrong.Job);
            await Sample("bad-trust",wrong,ai,"untrusted",ticket);
            await wrong.End(ct);
            await Eventually(()=>entry.Exited==2&&entry.Approved==1);
        }
        one=entry.Approve(node.Child,node.Job);
        await Sample("renewed",node,ai,"AI1",one);
        await Sample("held-deny",net,ai,"cancel",two,()=>{entry.Revoke(two);return Task.CompletedTask;});
        await Sample("revoked-net",net,ai,"unapproved");
        two=entry.Approve(net.Child,net.Job);
        link.Fault=Inject.LostBoth;
        await manager.Desktop("select",0);
        Require(link.Isolated&&gate is {Open:false,AiOpen:true});
        await Sample("paused",net,site,"deny",two);
        await Sample("survives",node,ai,"AI1",one);
        await manager.Desktop("select",0);Require(link.Current==0);
        await Sample("restored",net,store,"G1",two);
        Require(gate.Applications==entry&&gate.Standard==null&&gate.Edge==null&&entry.Approved==2);
        manager.Revoke();
        Require(entry.Live&&entry.Approved==0);
        await Sample("all-node",node,ai,"unapproved");
        await Sample("all-net",net,site,"unapproved");
        one=entry.Approve(node.Child,node.Job);two=entry.Approve(net.Child,net.Job);
        await Sample("last",node,ai,"AI1",one);
        var closed=new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        Closed+=(_,_)=>closed.TrySetResult();
        Close();await closed.Task.WaitAsync(ct);
        Require(!link.Active&&link.Clean&&Owner(port)==0&&!entry.Live&&entry.Approved==0);
        await Sample("exit-node",node,ai,"closed");
        await Sample("exit-net",net,ai,"closed");
        await node.End(ct);await net.End(ct);
        Note($"PASS portStable=true explicitUnchanged=true exits={entry.Exited} active={entry.Approved} listener=closed clients=closed");
    }
}
