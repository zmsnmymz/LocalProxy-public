using DshProxy.Core;
using DshProxy.Runtime;
using DshProxy.Desktop.Proxy;
using System.Diagnostics;
using System.IO;
using System.Text.Json;
using static DshProxy.Desktop.Proxy.Wire;

namespace DshProxy.Desktop;
public partial class Shell
{
    async Task VerifyApplication(){
        using var bridge=await Bridge();
        try{
            await using var origin=new AppOrigin();
            const string ordinary=ExplicitPolicy.Ordinary,ai=ExplicitPolicy.Private,cn="www.bilibili.com.invalid";
            const string store="store.steampowered.com.invalid",download="cdn.steamcontent.com.invalid";
            async Task<(int general,int dedicated,long up,long down,int errors)> Counts(){
                var d=Body(await Cli("metrics")).GetProperty("traffic");
                if(d.ValueKind!=JsonValueKind.Object){Require(!link.Active);return default;}
                return (d.GetProperty("generalConnects").GetInt32(),d.GetProperty("dedicatedConnects").GetInt32(),
                    d.GetProperty("upload").GetInt64(),d.GetProperty("download").GetInt64(),d.GetProperty("errors").GetInt32());
            }
            async Task Sample(string id,string host,string expected,string source,string code="ok",Func<Task>? between=null){
                Note("BEGIN app "+id);
                var desc=Body(await Cli("explain","--domain",host));
                var path=desc.GetProperty("application");
                var agent=Body(await Tool(bridge,"explain_route",new{domain=host})).GetProperty("application");
                Require(path.GetRawText()==agent.GetRawText()&&Value(path,"action")==expected&&!path.GetProperty("fallback").GetBoolean());
                if(expected=="native")Require(Value(desc,"effective")=="reject");
                var nonce=SwitchCore.RandomHex();
                string? password=id=="bad-auth"?SwitchCore.RandomHex():link.Gateway?.Password;
                var start=new ProcessStartInfo(Path.Combine(AppContext.BaseDirectory,"DshProxy.Cli.exe"),"--v14-client"){
                    UseShellExecute=false,CreateNoWindow=true,RedirectStandardInput=true,RedirectStandardOutput=true,RedirectStandardError=true};
                using var client=Process.Start(start)!;
                try{
                    origin.Client=client.Id;
                    // Only synthetic material crosses this private anonymous pipe.
                    await client.StandardInput.WriteLineAsync(Request.Json(new{host,nativePort=origin.NativePort,origin.PublicCert,nonce,password}));
                    async Task<JsonElement> Next()=>JsonSerializer.Deserialize<JsonElement>(
                        await client.StandardOutput.ReadLineAsync(reviewToken)??throw new InvalidDataException());
                    var first=await Next();
                    Require(Value(first,"action")==expected&&Value(first,"rule")==Value(path,"rule"));
                    if(between!=null)await between();
                    var before=await Counts();
                    int hits=origin.Hits,accepted=origin.Accepted,native=origin.Native,probes=link.Station!.Hits;
                    await client.StandardInput.WriteLineAsync("proceed");
                    client.StandardInput.Close();
                    var r=await Next();
                    await client.WaitForExitAsync(reviewToken);
                    Require(client.ExitCode==0&&(await client.StandardError.ReadToEndAsync(reviewToken)).Length==0&&
                        (await client.StandardOutput.ReadToEndAsync(reviewToken)).Length==0);
                    var after=await Counts();
                    int g=after.general-before.general,a=after.dedicated-before.dedicated;
                    long up=after.up-before.up,down=after.down-before.down;
                    int target=origin.Hits-hits,connections=origin.Accepted-accepted,direct=origin.Native-native;
                    int errors=after.errors-before.errors;
                    string result=Value(r,"code");
                    string observed=connections==0?"none":origin.LastPeer;
                    string receipt=code=="ok"&&r.TryGetProperty("proof",out var proof)&&
                        origin.Confirm(nonce,host,source,proof.GetString()!)?proof.GetString()![..12]:"none";
                    Note($"RESULT {id} action={expected} rule={Value(path,"rule")} outcome={result} native={direct} general={g} dedicated={a} upload={up} download={down} errors={errors} accepted={connections} target={target} probe={link.Station.Hits-probes} via={observed} signature={receipt}");
                    Require(result==code&&link.Station.Hits==probes&&observed==(id=="upstream-exit"?"none":source));
                    Require(errors==(id=="bad-auth"?1:0));
                    Require(target==(code is "ok" or "redirect"?1:0)&&connections==(code=="certificate"?1:target));
                    Require(direct==(source=="native"?1:0)&&g==(source=="G1"?1:0)&&a==(source=="AI1"?1:0));
                    Require(code=="ok"?receipt!="none":!r.TryGetProperty("proof",out _));
                    Require(g+a>0?up>0&&(id=="upstream-exit"?down==0:down>0):up==0&&down==0);
                }finally{
                    if(!client.HasExited){client.Kill();client.WaitForExit();}
                    origin.Client=0;
                }
            }
            async Task Rule(string action,string domain,string kind,string op){
                var plan=await PreviewAction(action,"--domain",domain,"--kind",kind);
                Code(await Commit(plan,op),"committed");
            }
            async Task ConnectBoth(){
                await manager.Desktop("connect");
                Require(link.Gateway is {Open:true,AiOpen:true});
            }
            using(var s=await Lines13(("G1",""),("AI1",""))){
                s.Application=origin;
                await ConnectBoth();
                await Sample("domestic",cn,"native","native");
                await Sample("download",download,"native","native");
                await Sample("download-sub","nested.xz.pphimalayanrt.com.invalid","native","native");
                await Sample("game-auth","auth.gaijinent.com.invalid","native","native");
                await Sample("steam-store",store,"general","G1");
                await Sample("ordinary",ordinary,"general","G1");
                await Sample("lookalike",ExplicitPolicy.Similar,"general","G1");
                await Sample("protected",ai,"dedicated","AI1");
                await Sample("bad-auth",ordinary,"general","none","refused");
                await Sample("bad-certificate","sub.ordinary.invalid","general","G1","certificate");
                origin.Redirect=true;
                try{await Sample("redirect",store,"general","G1","redirect");}
                finally{origin.Redirect=false;}
                await Sample("stale-native",cn,"native","none","changed",
                    ()=>Rule("deny","bilibili.com.invalid","suffix","native-off"));
                await Sample("user-native",cn,"reject","none","refused");
                await Rule("remove","bilibili.com.invalid","suffix","native-on");
                await Sample("native-again",cn,"native","native");
                await Sample("stale-proxy",store,"general","none","changed",()=>Rule("deny",store,"exact","store-off"));
                await Sample("user-store",store,"reject","none","refused");
                await Rule("remove",store,"exact","store-on");
                int port;
                using(var held=Listener())port=Number(held);
                async Task Restart(){
                    await manager.Disconnect();
                    Require(manager.Edit(manager.Records.ToList(),"G1","AI1",port));
                    await ConnectBoth();Require(link.Gateway!.Port==port);
                }
                int old=link.Gateway!.Port;
                await Sample("port-change",ordinary,"general","none","changed",Restart);
                Require(old!=port&&Owner(old)==0);
                await Sample("fresh-port",store,"general","G1");
                await Sample("same-port-stale",ai,"dedicated","none","changed",async ()=>{
                    await manager.Disconnect();await ConnectBoth();Require(link.Gateway!.Port==port);
                });
                await Sample("fresh-ai",ai,"dedicated","AI1");
                await Sample("stop-cached",cn,"native","none","changed",manager.Disconnect);
                await Sample("stopped",cn,"reject","none","refused");
            }
            using(var s=await Lines13(("G1",""))){
                s.Application=origin;
                await manager.Desktop("connect");Require(link.Gateway is {Open:true,AiOpen:false});
                await Sample("ai-unavailable",ai,"reject","none","refused");
                await Sample("ordinary-alone",ordinary,"general","G1");
                s.Fail(0);
                await Sample("upstream-exit",ordinary,"general","G1","unavailable");
                await manager.Disconnect();
            }
            using(var s=await Lines13(("G1","password"),("AI1",""))){
                s.Application=origin;
                await manager.Desktop("connect");Require(link.Isolated&&link.Gateway is {Open:false,AiOpen:true});
                await Sample("general-down",ordinary,"reject","none","refused");
                await Sample("ai-alone",ai,"dedicated","AI1");
                await Sample("native-alone",cn,"native","native");
                await manager.Disconnect();
            }
            Note("PASS client verified origins, current session and no fallback");
        }finally{await EndBridge(bridge);}
    }
}
