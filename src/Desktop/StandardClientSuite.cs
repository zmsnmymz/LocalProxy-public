using DshProxy.Core;
using DshProxy.Desktop.Proxy;
using DshProxy.Runtime;
using System.Diagnostics;
using System.IO;
using System.Text.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using static DshProxy.Desktop.Proxy.Wire;

namespace DshProxy.Desktop;

public partial class Shell
{
    // No route is given to this independent client's WebProxy.
    async Task VerifyStandardClient(string flag,bool secure=false){
        Require(manager.Lab&&Console.IsInputRedirected&&Console.IsOutputRedirected);
        using var bridge=await Bridge();
        try{
            await using var origin=new AppOrigin{AllowRelay=true};
            using var station=await Lines13(("G1",""),("G2",""),("AI1",""));
            station.Application=origin;
            int original;
            using(var reserved=Listener())original=Number(reserved);
            Require(manager.Edit(manager.Records.ToList(),"G1","AI1",original));
            await manager.Desktop("connect");
            Require(link.Gateway is {Open:true,AiOpen:true}&&link.Gateway.Port==original);
            async Task<string> Command(object message){
                await Console.Out.WriteLineAsync(Request.Json(message));await Console.Out.FlushAsync();
                // Console.In is synchronized and may block even for ReadLineAsync.
                // Keep the dispatcher free for live CLI / MCP and rule changes.
                var line=await Task.Run(Console.In.ReadLine,reviewToken).WaitAsync(TimeSpan.FromSeconds(22),reviewToken);
                if(line==null||line.Length>160)throw new InvalidDataException();
                return line;
            }
            int pid=int.Parse(await Command(new{op="identify"}));
            using var app=Process.GetProcessById(pid);
            Require(pid!=Environment.ProcessId&&app.ProcessName.Equals("pwsh",StringComparison.OrdinalIgnoreCase));
            origin.Client=pid;
            var grant=link.PermitStandard(secure);
            Require(grant.Persistent&&original>=20000);
            var keys=new List<string>();
            void OwnedKey(StandardGrant permission){
                // Query only the random temporary key created for this synthetic grant.
                using var key=permission.Identity!.Certificate.GetECDsaPrivateKey();
                keys.Add((key as ECDsaCng)?.Key.KeyName??throw new InvalidDataException());
            }
            if(secure)OwnedKey(grant);
            async Task WithLockedIndex(string phase,Func<Task> run){
                string path=Path.Combine(LocalStore.Home(true),"index.bin");
                var saved=SHA256.HashData(File.ReadAllBytes(path));
                using(var hold=File.Open(path,FileMode.Open,FileAccess.ReadWrite,FileShare.None)){
                    await run();
                    Require(!link.Active&&link.Clean&&link.Gateway==null&&link.Standard==null);
                }
                Require(saved.SequenceEqual(SHA256.HashData(File.ReadAllBytes(path))));
                Note($"PASS locked {phase} unchanged=true revoked=true released=true");
            }
            async Task Status(string state){
                var status=Body(await Cli("status")).GetProperty("standard");
                var remote=Body(await Tool(bridge,"status",new{})).GetProperty("standard");
                var meter=Body(await Cli("metrics")).GetProperty("standard");
                foreach(var item in new[]{status,remote,meter}){
                    Require(Value(item,"state")==state&&!item.GetProperty("applicationNative").GetBoolean()&&
                        !item.GetProperty("fallback").GetBoolean()&&!item.GetRawText().Contains(grant.Password,StringComparison.Ordinal));
                    if(state!="off"){
                        Require(Value(item,"transport")== (secure?"https":"http"));
                        var care=item.GetProperty("care");
                        Require(Value(care,"identity")== (secure?"require_private_trust_and_pin":"none")&&
                            Value(care,"clientVerification")=="unknown"&&Value(care,"reconnect")=="same_desktop_and_process");
                        if(secure)Require(item.GetProperty("tls").GetProperty("authenticated").GetInt32()==grant.Identity!.Authenticated&&
                            !item.GetRawText().Contains(grant.Identity.Pin,StringComparison.Ordinal));
                    }
                    if(state!="off")Require(item.GetProperty("relay").GetInt32()==grant.Relay&&item.GetProperty("general").GetInt32()==grant.General&&
                        item.GetProperty("dedicated").GetInt32()==grant.AI&&item.GetProperty("denied").GetInt32()==grant.Denied);
                }
                Note($"PASS standard state={state} cli=mcp metrics=matched");
            }
            await Status("waiting");
            Require(await Command(new{op="open",key=grant.Password,port=origin.NativePort,entry=original,cert=origin.PublicCert,trust=grant.Identity==null?null:Convert.ToBase64String(grant.Identity.Certificate.RawData)})=="ready");
            string cn=LateName("bilibili.com.invalid"),dl=LateName("steamcontent.com.invalid"),ai=LateName("ai.invalid"),
                store=LateName("store.steampowered.com.invalid"),market=LateName("steamcommunity.com.invalid"),unknown=LateName("unknown.invalid");
            Note("PASS independent WebProxy ready before names");
            async Task Rule(string action,string host,string op){
                var plan=await PreviewAction(action,"--domain",host,"--kind","exact");
                Code(await Commit(plan,op),"committed");
            }
            async Task Sample(string id,string name,string action,string from,string outcome="ok",Func<Task>? mid=null){
                Note("BEGIN standard "+id);
                var p=Body(await Cli("explain","--domain",name)).GetProperty("standard");
                var m=Body(await Tool(bridge,"explain_route",new{domain=name})).GetProperty("standard");
                Require(Value(p,"action")==action&&p.GetRawText()==m.GetRawText()&&!p.GetProperty("native").GetBoolean()&&!p.GetProperty("fallback").GetBoolean());
                string nonce=SwitchCore.RandomHex();
                int hits=origin.Hits,calls=origin.Accepted,native=origin.Native,probes=station.Hits,relay=origin.Relayed;
                int ordinary=grant.General,dedicated=grant.AI,local=grant.Relay,blocked=grant.Denied;
                var transport=link.Gateway?.Standard?.Identity;
                int attempts=transport?.Attempts??0,authenticated=transport?.Authenticated??0,started=transport?.Data??0;
                int control=0;
                if(mid!=null){
                    origin.Waiting=new(TaskCreationOptions.RunContinuationsAsynchronously);
                    origin.Resume=new(TaskCreationOptions.RunContinuationsAsynchronously);
                }
                var request=Command(new{op="get",name,nonce});
                if(mid!=null){
                    try{
                        var reached=origin.Waiting!.Task;
                        if(await Task.WhenAny(request,reached)==request)throw new InvalidDataException();
                        await reached.WaitAsync(TimeSpan.FromSeconds(9),reviewToken);
                        int prior=station.Hits;
                        await mid();
                        control=station.Hits-prior;
                        if(outcome=="cancel")await request.WaitAsync(TimeSpan.FromSeconds(8),reviewToken);
                    }finally{
                        origin.Waiting=null;
                        origin.Resume!.TrySetResult();
                    }
                }
                string reply=await request;
                int g=grant.General-ordinary,a=grant.AI-dedicated,l=grant.Relay-local,d=origin.Native-native;
                int n=origin.Hits-hits,accepted=origin.Accepted-calls,b=grant.Denied-blocked;
                string receipt="none";
                if(reply.Length==64&&reply.All(char.IsAsciiHexDigit)){
                    Require(origin.Confirm(nonce,name,from,reply));
                    receipt=secure?"verified":reply[..12];reply="ok";
                }
                string result=reply is "ok" or "failed" or "proxy" or "certificate" or "timeout"?reply:"invalid";
                string via=accepted>0?origin.LastPeer:"none";
                Note($"STANDARD {id} action={action} rule={Value(p,"rule")} result={result} native={d} relay={l} general={g} dedicated={a} denied={b} target={n} accepted={accepted} via={via} probe={station.Hits-probes-control} control={control} receipt={receipt}");
                if(secure){
                    int auth=(transport?.Authenticated??0)-authenticated;
                    int sockets=(transport?.Attempts??0)-attempts;
                    int data=(transport?.Data??0)-started;
                    Note($"TLS {id} attempts={sockets} data={data} authenticated={auth} target={n} received={(result=="ok"?1:0)}");
                    Require(auth<=data&&data<=sockets&&auth>=g+a+l+b);
                    if(id is "rotated-secret" or "after-emergency")Require(sockets>=1&&auth==0&&data==0);
                    if(from=="none"&&action!="reject")Require(auth==0);
                }
                Require(!app.HasExited&&station.Hits-probes==control&&control==(id=="held-ai"?1:0));
                Require(outcome switch{
                    "loss"=>result is "failed" or "timeout",
                    // The stock handler can retry an idempotent GET when the held
                    // tunnel closes before headers. That retry must stop at CONNECT.
                    "cancel"=>secure&&id=="revoke-live"?result=="failed":result=="proxy",
                    _=>result==outcome});
                // Only an origin certificate error permits a target TLS connection.
                Require(n==(outcome is "ok" or "cancel"?1:0)&&accepted==(id=="bad-cert"?1:n));
                Require(d==0&&l==origin.Relayed-relay&&l==(from=="relay"?1:0)&&
                    g==(from is "G1" or "G2"?1:0)&&a==(from=="AI1"?1:0)&&b==(action=="reject"||id is "live-block" or "deny-held"?1:0));
                Require(via==(outcome=="loss"?"none":from)&&((outcome=="ok")== (receipt!="none")));
            }
            await Sample("local",cn,"relay","relay");
            await Sample("ai",ai,"dedicated","AI1");
            await Status("bound");
            if(flag is "--v17-port" or "--v18-port"){
                int next;
                using(var held=Listener())next=Number(held);
                Require(next!=original);
                await manager.Disconnect();
                Require(manager.Edit(manager.Records.ToList(),"G1","AI1",next));
                await manager.Desktop("connect");
                Require(link.Gateway!.Port==next&&link.Standard==null&&Owner(original)==0);
                await Status("off");
                Require(await Command(new{op="retire"})=="ready");
                await Sample("port-ai",ai,"disabled","none",secure?"certificate":"failed");
                await Sample("port-local",cn,"disabled","none",secure?"certificate":"failed");
                if(secure){
                    grant=link.PermitStandard(true);OwnedKey(grant);
                    Require(await Command(new{op="rebind",key=grant.Password,port=origin.NativePort,entry=next,
                        cert=origin.PublicCert,trust=Convert.ToBase64String(grant.Identity!.Certificate.RawData)})=="ready");
                    await Sample("new-port-ai",ai,"dedicated","AI1");
                    await Sample("new-port-general",store,"general","G1");
                    await Status("bound");
                }
            }else if(flag is "--v17-revoke" or "--v18-revoke"){
                await Sample("revoke-live",cn,"relay","relay","cancel",()=>{manager.Revoke();return Task.CompletedTask;});
                await Status("off");
                await Sample("revoked-ai",ai,"disabled","none",secure?"failed":"proxy");
                await Sample("revoked-local",cn,"disabled","none",secure?"failed":"proxy");
                var second=link.PermitStandard(secure);
                Require(second.Password!=grant.Password);
                await Sample("rotated-secret",ai,"dedicated","none",secure?"certificate":"proxy");
                Require(second.AI==0&&second.General==0&&second.Relay==0);
                if(secure){
                    OwnedKey(second);
                    await WithLockedIndex("emergency",async ()=>{
                        Code(await Cli("rescue","disconnect"),"denied");
                        Require(link.Active&&link.Standard==second);
                        var originalCheck=manager.ConfirmEmergency;
                        manager.ConfirmEmergency=()=>manager.Lab;
                        try{Code(await Cli("rescue","disconnect"),"disconnected");}
                        finally{manager.ConfirmEmergency=originalCheck;}
                        Require(Owner(original)==0);
                    });
                    await manager.Desktop("connect");
                    grant=link.PermitStandard(true);OwnedKey(grant);
                    await Sample("after-emergency",ai,"dedicated","none","certificate");
                }else link.RevokeStandard();
            }else{
                if(!secure){
                    int calls=origin.Accepted,probes=station.Hits;
                    Require(await Command(new{op="boundary",name=cn})=="checked");
                    Require(grant.RejectedHello==1&&grant.Denied==4&&calls==origin.Accepted&&probes==station.Hits);
                    Note("PASS boundary local=403 private=403 localhost=403 wrongPort=403 sniMismatch=closed accepted=0 probe=0");
                }
                await Sample("steam",store,"general","G1");
                await Sample("ordinary",market,"general","G1");
                await Sample("download",dl,"relay","relay");
                await Sample("unknown",unknown,"general","G1");
                await Sample("bad-cert","sub.ordinary.invalid","general","G1","certificate");
                await Sample("live-block",cn,"relay","relay","cancel",()=>Rule("deny",cn,"deny-local"));
                await Sample("denied",cn,"reject","none","proxy");
                await Rule("remove",cn,"undo-local");
                await Sample("allowed-again",cn,"relay","relay");
                await Sample("deny-held",market,"general","G1","cancel",()=>Rule("deny",market,"deny-held"));
                await Sample("denied-general",market,"reject","none","proxy");
                await Rule("remove",market,"undo-held");
                await manager.Disconnect();
                link.LoseDedicated=true;
                try{await manager.Desktop("connect");}finally{link.LoseDedicated=false;}
                Require(link.Gateway is {Open:true,AiOpen:false}&&link.DedicatedError=="lost_receipt");
                await Sample("cold-ai",ai,"reject","none","proxy");
                await Sample("cold-ordinary",market,"general","G1");
                await manager.Disconnect();
                await manager.Desktop("connect");
                link.Fault=Inject.LostBoth;
                await manager.Desktop("select",1);
                Require(link.Isolated&&link.Gateway is {Open:false,AiOpen:true});
                await Sample("paused-ordinary",market,"reject","none","proxy");
                await Sample("paused-ai",ai,"dedicated","AI1");
                await manager.Desktop("select",0);Require(link.Current==0);
                await Sample("held-ai",ai,"dedicated","AI1","ok",async ()=>{await manager.Desktop("select",1);Require(link.Current==1);});
                await Sample("switched",market,"general","G2");
                await Sample("steady-ai",ai,"dedicated","AI1");
                await manager.Disconnect();
                await Status("suspended");
                await manager.Desktop("connect");
                Require(link.Gateway!.Port==original&&link.Gateway.Standard==grant);
                await Status("bound");
                await Sample("same-port",market,"general","G2");
                await Sample("same-port-ai",ai,"dedicated","AI1");
                station.Fail(1);
                await Sample("general-exit",market,"general","G2","loss");
                await Sample("only-ai",ai,"dedicated","AI1");
                await manager.Desktop("select",0);Require(link.Current==0);
                await Sample("restored",market,"general","G1");
                station.Fail(2);
                await Sample("ai-exit",ai,"dedicated","AI1","loss");
                await Sample("only-general",market,"general","G1");
                await Sample("local-last",cn,"relay","relay");
                await Status("bound");
            }
            int port=link.Gateway!.Port;
            var closed=new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            Closed+=(_,_)=>closed.TrySetResult();
            async Task Quit(){Close();await closed.Task.WaitAsync(reviewToken);}
            if(secure){
                await WithLockedIndex("exit",Quit);
                Require(keys.Count>0&&keys.All(k=>!CngKey.Exists(k)));
                Note($"PASS private keys released count={keys.Count}");
            }else await Quit();
            Require(!link.Active&&link.Clean&&Owner(port)==0&&!app.HasExited);
            Require(await Command(new{op="closed",cn,ai})=="waiting");
            Note("PASS desktop closed prior to client");
        }finally{await EndBridge(bridge);}
    }
}
