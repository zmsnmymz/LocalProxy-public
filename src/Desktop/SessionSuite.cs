using DshProxy.Core;
using DshProxy.Desktop.Proxy;
using DshProxy.Runtime;
using System.Diagnostics;
using System.IO;
using System.Text.Json;
using static DshProxy.Desktop.Proxy.Wire;

namespace DshProxy.Desktop;

public partial class Shell
{
    // The external PowerShell process owns a single .NET HttpClient. It
    // receives test challenges, never a per-host proxy, action or answer.
    async Task VerifySession(bool rotate){
        Require(manager.Lab&&Console.IsInputRedirected&&Console.IsOutputRedirected);
        using var bridge=await Bridge();
        try{
            await using var origin=new AppOrigin();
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
                // Keep the dispatcher free for the application's live route request.
                var line=await Task.Run(Console.In.ReadLine,reviewToken).WaitAsync(TimeSpan.FromSeconds(22),reviewToken);
                if(line==null||line.Length>160)throw new InvalidDataException();
                return line;
            }
            int pid=int.Parse(await Command(new{op="identify"}));
            using var app=Process.GetProcessById(pid);
            Require(pid!=Environment.ProcessId&&app.ProcessName.Equals("pwsh",StringComparison.OrdinalIgnoreCase));
            origin.Client=pid;
            string key=link.Gateway!.Password;
            Require(await Command(new{op="open",key,port=origin.NativePort,cert=origin.PublicCert})=="ready");
            string Host(string zone)=>"v16-"+SwitchCore.RandomHex()[..12].ToLowerInvariant()+"."+zone;
            string cn=Host("bilibili.com.invalid"),dl=Host("steamcontent.com.invalid"),ai=Host("ai.invalid"),
                store=Host("store.steampowered.com.invalid"),market=Host("steamcommunity.com.invalid"),unknown=Host("unknown.invalid");
            Note("PASS one external application ready before names");
            async Task Status(bool available){
                var status=Body(await Cli("status")).GetProperty("sessionClient");
                var remote=Body(await Tool(bridge,"status",new{})).GetProperty("sessionClient");
                Require(status.GetRawText()==remote.GetRawText()&&status.GetProperty("available").GetBoolean()==available&&
                    Value(status,"availabilityBasis")=="local_session_only"&&
                    !status.GetProperty("fallback").GetBoolean());
                Note($"PASS status available={available} cli=mcp");
            }
            async Task<string> Explain(string host,string action){
                var p=Body(await Cli("explain","--domain",host)).GetProperty("application");
                var m=Body(await Tool(bridge,"explain_route",new{domain=host})).GetProperty("application");
                Require(Value(p,"action")==action&&p.GetRawText()==m.GetRawText()&&!p.GetProperty("fallback").GetBoolean());
                return Value(p,"rule");
            }
            async Task Rule(string action,string host,string op){
                var plan=await PreviewAction(action,"--domain",host,"--kind","exact");
                Code(await Commit(plan,op),"committed");
            }
            async Task<(int g,int a,int errors)> Meter(){
                if(!link.Active)return default;
                var d=Body(await Cli("metrics")).GetProperty("traffic");
                return(d.GetProperty("generalConnects").GetInt32(),d.GetProperty("dedicatedConnects").GetInt32(),d.GetProperty("errors").GetInt32());
            }
            async Task Sample(string id,string name,string action,string from,string outcome="ok",Func<Task>? mid=null){
                Note("BEGIN session "+id);
                string rule=await Explain(name,action);
                string nonce=SwitchCore.RandomHex();
                var before=await Meter();
                int hits=origin.Hits,calls=origin.Accepted,native=origin.Native,probes=station.Hits;
                bool stale=outcome=="stale";
                int controlProbes=0;
                if(mid!=null){
                    if(stale){origin.DuringTls=new(TaskCreationOptions.RunContinuationsAsynchronously);origin.ContinueTls=new(TaskCreationOptions.RunContinuationsAsynchronously);}
                    else{origin.Waiting=new(TaskCreationOptions.RunContinuationsAsynchronously);origin.Resume=new(TaskCreationOptions.RunContinuationsAsynchronously);}
                }
                var request=Command(new{op="get",name,nonce});
                if(mid!=null){
                    try{
                        var reached=(stale?origin.DuringTls!:origin.Waiting!).Task;
                        if(await Task.WhenAny(request,reached)==request)throw new InvalidDataException();
                        await reached.WaitAsync(TimeSpan.FromSeconds(9),reviewToken);
                        int prior=station.Hits;
                        await mid();
                        controlProbes=station.Hits-prior;
                    }finally{
                        origin.Waiting=origin.DuringTls=null;
                        origin.ContinueTls?.TrySetResult();origin.Resume?.TrySetResult();
                    }
                }
                string reply=await request;
                var after=await Meter();
                int g=after.g-before.g,a=after.a-before.a,d=origin.Native-native,n=origin.Hits-hits,accepted=origin.Accepted-calls;
                string receipt="none";
                if(reply.Length==64&&reply.All(char.IsAsciiHexDigit)){
                    Require(origin.Confirm(nonce,name,from,reply));
                    receipt=reply[..12];reply="ok";
                }
                string result=reply is "ok" or "failed" or "redirect" or "certificate" or "timeout" or "reject" or "changed" or "inactive"?reply:"invalid";
                string via=accepted>0?origin.LastPeer:"none";
                Note($"SESSION {id} action={action} rule={rule} result={result} native={d} general={g} dedicated={a} target={n} accepted={accepted} via={via} probe={station.Hits-probes-controlProbes} control={controlProbes} receipt={receipt}");
                Require(!app.HasExited&&station.Hits-probes==controlProbes&&controlProbes==(id=="held-ai"?1:0)&&before.errors==after.errors);
                Require(outcome switch{
                    "loss"=>result is "failed" or "timeout","stale"=>result is "reject" or "changed",
                    _=>result==outcome});
                Require(n==(outcome is "ok" or "redirect"?1:0)&&accepted==(outcome is "certificate" or "stale"?1:n));
                Require(d==(from=="native"?1:0)&&g==(from is "G1" or "G2"?1:0)&&a==(from=="AI1"?1:0));
                Require(via==(outcome=="loss"?"none":from)&&((outcome=="ok")== (receipt!="none")));
            }
            await Status(true);
            await Sample("native",cn,"native","native");
            await Sample("ai",ai,"dedicated","AI1");
            if(rotate){
                int next;
                using(var held=Listener())next=Number(held);
                Require(next!=original);
                await manager.Disconnect();
                Require(manager.Edit(manager.Records.ToList(),"G1","AI1",next));
                await manager.Desktop("connect");
                Require(link.Gateway!.Port==next&&link.Gateway.Password!=key&&Owner(original)==0);
                using var decoy=Listener(original);
                await Sample("port-rotated",ai,"dedicated","none","inactive");
                await Sample("port-native",cn,"native","none","inactive");
                Require(!decoy.Pending());
                Note("PASS changed port requires fresh authentication oldListener=0");
            }else{
                await Sample("steam",store,"general","G1");
                await Sample("ordinary",market,"general","G1");
                await Sample("download",dl,"native","native");
                await Sample("unknown",unknown,"general","G1");
                await Sample("late",Host("unknown.invalid"),"general","G1");
                await Sample("bad-cert","sub.ordinary.invalid","general","G1","certificate");
                origin.Redirect=true;
                try{await Sample("redirect",store,"general","G1","redirect");}finally{origin.Redirect=false;}
                await Sample("stale-native",cn,"native","native","stale",()=>Rule("deny",cn,"stale-cn"));
                await Sample("deny-native",cn,"reject","none","reject");
                await Rule("remove",cn,"again-cn");
                await Sample("native-again",cn,"native","native");
                await Sample("held",market,"general","G1","ok",()=>Rule("deny",market,"deny-held"));
                await Sample("deny-held",market,"reject","none","reject");
                await Rule("remove",market,"undo-held");
                await Sample("proxy-again",market,"general","G1");
                await Sample("stale-proxy",unknown,"general","G1","stale",()=>Rule("deny",unknown,"deny-proxy"));
                await Rule("remove",unknown,"undo-proxy");
                await Sample("held-ai",ai,"dedicated","AI1","ok",async ()=>{await manager.Desktop("select",1);Require(link.Current==1);});
                await Sample("switched",market,"general","G2");
                await Sample("steady-ai",ai,"dedicated","AI1");
                await manager.Disconnect();
                await Status(false);
                await Sample("stopped-ai",ai,"reject","none","inactive");
                await Sample("stopped-cn",cn,"reject","none","inactive");
                await manager.Desktop("connect");
                Require(link.Gateway!.Port==original&&link.Gateway.Password==key);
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
                await Sample("native-last",cn,"native","native");
            }
            int port=link.Gateway!.Port;
            var closed=new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            Closed+=(_,_)=>closed.TrySetResult();
            Close();await closed.Task.WaitAsync(reviewToken);
            Require(!link.Active&&link.Clean&&Owner(port)==0&&!app.HasExited);
            Require(await Command(new{op="closed",port,cn,ai})=="waiting");
            Note("PASS desktop closed prior to client");
        }finally{await EndBridge(bridge);}
    }
}
