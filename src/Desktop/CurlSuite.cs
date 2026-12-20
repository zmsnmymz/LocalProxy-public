using System.Diagnostics;
using System.IO;
using System.Text.Json;
using DshProxy.Core;
using DshProxy.Desktop.Proxy;
using static DshProxy.Desktop.Proxy.Wire;

namespace DshProxy.Desktop;

public partial class Shell
{
    async Task VerifyCurl(){
        using var bridge=await Bridge();
        try{
            await using var origin=new AppOrigin();
            const string normal=ExplicitPolicy.Ordinary,ai=ExplicitPolicy.Private,cn="www.bilibili.com.invalid";
            const string store="store.steampowered.com.invalid",dl="cdn.steamcontent.com.invalid";
            async Task<(int g,int a,long up,long down,int e)> Counts(){
                var d=Body(await Cli("metrics")).GetProperty("traffic");
                return (d.GetProperty("generalConnects").GetInt32(),d.GetProperty("dedicatedConnects").GetInt32(),
                    d.GetProperty("upload").GetInt64(),d.GetProperty("download").GetInt64(),d.GetProperty("errors").GetInt32());
            }
            string? expired=null;
            async Task Refused(string key,string label){
                var gate=link.Gateway!;
                using var c=await Connect(gate.Port,Environment.ProcessId,()=>link.Gateway==gate,reviewToken);
                var stream=c.GetStream();
                await Send(stream,$"CONNECT {normal}:443 HTTP/1.1\r\nHost: {normal}:443\r\nProxy-Authorization: Basic {key}\r\n\r\n",reviewToken);
                Require((await Read(stream,reviewToken,true)).StartsWith("HTTP/1.1 407 ",StringComparison.Ordinal));
                Note($"PASS credential {label} connect=407");
            }
            string Url(string host)=>"https://"+host+"/"+SwitchCore.RandomHex();
            async Task Rule(string action,string host,string op){
                var p=await PreviewAction(action,"--domain",host,"--kind","exact");
                Code(await Commit(p,op),"committed");
            }
            async Task Batch(string id,params (string host,string expected)[] requests){
                Note("BEGIN curl "+id);
                var urls=requests.Select(x=>Url(x.host)).ToArray();
                string input=Path.Combine(captureDir,"synthetic-list.txt");
                File.WriteAllLines(input,urls);
                var plan=new Coordinator.CurlBatch(manager,ReadCurlList(input),origin);
                File.Delete(input);
                for(int i=0;i<requests.Length;i++){
                    var (host,to)=requests[i];
                    var path=Body(await Cli("explain","--domain",host)).GetProperty("application");
                    var agent=Body(await Tool(bridge,"explain_route",new{domain=host})).GetProperty("application");
                    string action=to switch{"native"=>"native","denied"=>"reject","AI1" or "lost" or "auth"=>"dedicated",_=>"general"};
                    Require(path.GetRawText()==agent.GetRawText()&&Value(path,"action")==action&&!path.GetProperty("fallback").GetBoolean()
                        &&plan.Route(i).Action==action&&Value(path,"rule")==plan.Route(i).Rule);
                }
                int hits=origin.Hits,accepted=origin.Accepted,native=origin.Native,probes=link.Station!.Hits;
                var before=await Counts();
                var result=await plan.Run(id=="auth");
                var after=await Counts();
                int g=after.g-before.g,a=after.a-before.a,e=after.e-before.e,targets=origin.Hits-hits;
                long up=after.up-before.up,down=after.down-before.down;
                int direct=origin.Native-native,arrivals=origin.Accepted-accepted;
                Note($"BATCH {id} items={requests.Length} processes={plan.Processes} profiles={plan.Profiles} exit={result.Exit} completed={result.Completed} native={direct} general={g} dedicated={a} errors={e} arrivals={arrivals} target={targets} upload={up} download={down} probe={link.Station.Hits-probes}");
                var report=File.ReadAllLines(Path.Combine(result.Folder,"results.csv"));
                Require(report.Length==requests.Length+1);
                if(id=="mixed")Require(result.Exit==0&&report[4]=="4,reject,denied,1,403,0,22,0"&&result.Completed==4);
                int good=0;
                for(int i=0;i<requests.Length;i++){
                    var row=result.Results[i];
                    Require(report[i+1].Split(',')[2]==row.Result);
                    var (host,to)=requests[i];
                    string sig="none";
                    string file=Path.Combine(result.Folder,$"item-{i+1:00}.bin");
                    if(File.Exists(file)){
                        string nonce=new Uri(urls[i]).AbsolutePath[1..];
                        var proof=File.ReadAllText(file);
                        Require(origin.Confirm(nonce,host,to,proof));sig=proof[..12];
                    }
                    Note($"ITEM {id} index={i} route={plan.Route(i).Action} rule={plan.Route(i).Rule} expected={to} proxy={row.Proxy} connect={row.Connect} http={row.Http} exit={row.Exit} bytes={row.Size} sockets={row.Connections} result={row.Result} signature={sig}");
                    Require(row.Proxy==(to=="native"?0:1));
                    if(to is "denied" or "auth")Require(row.Connect==(to=="auth"?407:403)&&row.Exit!=0&&row.Http==0&&sig=="none");
                    else if(to is "certificate" or "lost")Require(row.Exit!=0&&row.Http==0&&sig=="none"&&(to!="certificate"||row.Exit==60));
                    else if(to=="redirect")Require(row.Http==302&&row.Exit==0&&sig=="none");
                    else{
                        Require(row.Connect==(to=="native"?0:200)&&row.Http==200&&row.Exit==0&&row.Size==64&&sig!="none");good++;
                    }
                }
                Require(result.Completed==good&&link.Station.Hits==probes&&direct==requests.Count(x=>x.expected=="native"));
                Require(targets==good+requests.Count(x=>x.expected=="redirect")&&arrivals==targets+requests.Count(x=>x.expected=="certificate"));
                Require(g==requests.Count(x=>x.expected is "G1" or "G2" or "certificate" or "redirect")&&
                    a==requests.Count(x=>x.expected is "AI1" or "lost")&&e==requests.Count(x=>x.expected is "denied" or "auth"));
                Require(g+a==0?up==0&&down==0:up>0&&(down>0||id=="lost"));
                Require(link.Gateway!.Curl==null&&origin.Client==0);
                bool stale=false;
                try{await plan.Run();}catch(InvalidOperationException){stale=true;}
                Require(stale&&plan.Processes==1&&plan.Profiles==1&&origin.Hits-hits==targets);
                Note("PASS batch "+id);
            }
            async Task Stale(string id,Func<Task> change){
                var old=new Coordinator.CurlBatch(manager,[Url(cn),Url(ai)],origin);
                await change();
                int hits=origin.Hits,d=origin.Native;
                bool stale=false;
                try{await old.Run();}catch(InvalidOperationException){stale=true;}
                Require(stale&&old.Processes==0&&old.Profiles==0&&hits==origin.Hits&&d==origin.Native&&origin.Client==0);
                Note($"PASS stale {id} processes=0 native=0 target=0");
            }
            async Task Running(string id,Func<Task> interrupt){
                origin.Waiting=new(TaskCreationOptions.RunContinuationsAsynchronously);
                origin.Resume=new(TaskCreationOptions.RunContinuationsAsynchronously);
                var before=await Counts();
                int hits=origin.Hits,d=origin.Native;
                var request=new Coordinator.CurlBatch(manager,[Url(normal),Url(cn),Url(ai)],origin).Run();
                try{
                    if(await Task.WhenAny(request,origin.Waiting.Task)==request)await request;
                    await origin.Waiting.Task.WaitAsync(TimeSpan.FromSeconds(10),reviewToken);
                    using var child=Process.GetProcessById(origin.Client);
                    Require(!child.HasExited&&child.MainModule?.FileName==Path.Combine(Environment.SystemDirectory,"curl.exe"));
                    var after=await Counts();
                    Require(after.g-before.g==1&&after.a==before.a&&origin.Hits==hits+1&&origin.Native==d);
                    if(id=="user-rule"){
                        expired=link.Gateway!.Curl!.Basic;
                        await Refused(expired,"foreign-process");
                    }
                    await interrupt();
                    bool cancelled=false;
                    try{await request;}catch(OperationCanceledException){cancelled=true;}
                    Require(cancelled&&child.HasExited&&origin.Native==d&&origin.Hits==hits+1);
                    Note($"PASS interrupted {id} general=1 native=0 dedicated=0 target=1 child=closed");
                }finally{origin.Waiting=null;origin.Resume.TrySetResult();}
            }
            using(var s=await Lines13(("G1",""),("G2",""),("AI1",""))){
                s.Application=origin;
                await manager.Desktop("connect");Require(link.Gateway is {Open:true,AiOpen:true});
                await Rule("deny",normal,"curl-off");
                await Batch("mixed",(cn,"native"),(store,"G1"),(ai,"AI1"),(normal,"denied"),(dl,"native"));
                await Rule("remove",normal,"curl-on");
                await Batch("auth",(ai,"auth"));
                await Batch("bad-cert",("sub.ordinary.invalid","certificate"));
                origin.Redirect=true;
                try{await Batch("redirect",(store,"redirect"));}finally{origin.Redirect=false;}
                await Running("user-rule",()=>Rule("deny",cn,"curl-block-cn"));
                await Refused(expired!,"expired");
                await Batch("deny-native",(cn,"denied"),(ai,"AI1"),(normal,"G1"));
                await Rule("remove",cn,"curl-allow-cn");
                await Running("revoke",()=>{manager.Revoke();return Task.CompletedTask;});
                await Running("switch",async ()=>{await manager.Desktop("select",1);Require(link.Current==1);});
                await Batch("switched",(normal,"G2"),(ai,"AI1"),(cn,"native"));
                int old=link.Gateway!.Port,port;
                using(var held=Listener())port=Number(held);
                await Stale("changed-port",async ()=>{
                    await manager.Disconnect();
                    Require(manager.Edit(manager.Records.ToList(),"G1","AI1",port));
                    await manager.Desktop("connect");Require(link.Gateway!.Port==port&&old!=port&&Owner(old)==0);
                });
                await Batch("new-port",(cn,"native"),(ai,"AI1"),(normal,"G1"));
                await Stale("same-port",async ()=>{
                    await manager.Disconnect();await manager.Desktop("connect");
                    Require(link.Gateway!.Port==port);
                });
                await Refused(expired!,"reconnected");
                await Batch("same-port",(ai,"AI1"),(normal,"G1"));
                await Stale("revoke",()=>{manager.Revoke();return Task.CompletedTask;});
                await Running("disconnect",manager.Disconnect);
                await manager.Desktop("connect");
                s.Fail(2);
                await Batch("lost",(ai,"lost"));
                await Batch("still-general",(normal,"G1"),(cn,"native"));
                await Stale("stopped",manager.Disconnect);
            }
            using(var s=await Lines13(("G1",""))){
                s.Application=origin;await manager.Desktop("connect");
                await Batch("no-ai",(ai,"denied"),(normal,"G1"),(cn,"native"));
                await manager.Disconnect();
            }
            using(var s=await Lines13(("G1","password"),("AI1",""))){
                s.Application=origin;await manager.Desktop("connect");Require(link.Isolated);
                await Batch("no-general",(normal,"denied"),(ai,"AI1"),(cn,"native"));
                await manager.Disconnect();
            }
            using(var s=await Lines13(("G1",""),("AI1",""))){
                s.Application=origin;await manager.Desktop("connect");
                int activePort=link.Gateway!.Port;
                await Running("exit",async ()=>{
                    var closed=new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                    Closed+=(_,_)=>closed.TrySetResult();
                    Close();await closed.Task.WaitAsync(reviewToken);
                    Require(!link.Active&&link.Clean&&personal.Count==0&&Owner(activePort)==0);
                });
            }
            Note("PASS curl closed batch, no automatic fallback");
        }finally{await EndBridge(bridge);}
    }
}
