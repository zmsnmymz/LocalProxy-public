using System.IO;
using System.Diagnostics;
using System.IO.Pipes;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using DshProxy.Core;
using DshProxy.Desktop.Proxy;
using static DshProxy.Desktop.Proxy.Wire;

namespace DshProxy.Desktop;
public partial class Shell
{
    // Synthetic regression of the port, authenticated broker, routing and
    // teardown. No Edge launch, browser flags, production profile or UI automation.
    async Task VerifyEdgeChain(){
        Require(manager.Lab&&!link.Active&&manager.Version==0);
        Note("SCOPE synthetic_curl browser=not_started public=0 proof=target_signature");
        using var bridge=await Bridge();
        try{
            await using var origin=new AppOrigin{AllowRelay=true};
            using var station=await Lines13(("G1",""),("G2",""),("AI1",""));
            station.Application=origin;
            await manager.Desktop("connect");
            var gate=link.Gateway!;
            Require(gate.Open&&gate.AiOpen);
            var exe=EngineFile.Local(Path.Combine(Environment.SystemDirectory,"curl.exe"));
            using var file=File.OpenRead(exe);
            Require(Convert.ToHexString(SHA256.HashData(file))=="3345339164CF384EFF527B6C3160FEA8D849A4231EC6CA80513E3A739E505168");
            string dir=EngineFile.Local(Path.Combine(captureDir,"chain-"+Guid.NewGuid().ToString("N")));
            Directory.CreateDirectory(dir);
            string cert=Path.Combine(dir,"origin.pem");
            File.WriteAllText(cert,PemEncoding.WriteString("CERTIFICATE",Convert.FromBase64String(origin.PublicCert)));
            // No browser required to verify the native job, path, creation
            // time, parent and rejection of a non-network process role.
            using var parent=Process.GetCurrentProcess();
            var other=link.PermitStandard(true);
            var window=await link.OpenEdge(true);
            int serial=1;
            async Task<JsonElement> State(string phase,string expected,int generation){
                var cli=Body(await Cli("status")).GetProperty("edge");
                var meter=Body(await Cli("metrics")).GetProperty("edge");
                var rpc=Body(await Tool(bridge,"status",new{})).GetProperty("edge");
                var metrics=Body(await Tool(bridge,"get_metrics",new{})).GetProperty("edge");
                string data=cli.GetRawText();
                Note("STATE "+phase+" "+data);
                Require(cli.GetProperty("generation").GetInt32()==generation&&Value(cli,"state")==expected&&
                    Value(cli,"scope")=="synthetic_curl"&&!cli.GetProperty("fallback").GetBoolean()&&
                    !data.Contains(window.Grant.Password,StringComparison.Ordinal)&&!data.Contains(gate.Password,StringComparison.Ordinal)&&
                    data==meter.GetRawText()&&data==rpc.GetRawText()&&data==metrics.GetRawText());
                return cli;
            }
            var cn=LateName("bilibili.com.invalid");var store=LateName("store.steampowered.com.invalid");
            var ai=LateName("ai.invalid");var otherSite=LateName("unknown.invalid");
            async Task Sample(string id,string host,string want,bool unrelated=false,bool pause=false){
                var proof=SwitchCore.RandomHex();
                var old=origin.Hits;int native=origin.Native;int probes=station.Hits;
                int before=window.Grant.Identity!.Authenticated;
                var route=Body(await Cli("explain","--domain",host)).GetProperty("edge");
                var m=Body(await Tool(bridge,"explain_route",new{domain=host})).GetProperty("edge");
                Require(route.GetRawText()==m.GetRawText()&&!route.GetProperty("fallback").GetBoolean());
                string cfg=string.Join("\n",new[]{"silent","fail","globoff","http1.1","proto = \"=https\"",
                    "max-time = 12","connect-timeout = 7","max-filesize = 256","retry = 0","cacert = \"origin.pem\"",
                    $"resolve = \"*:{origin.NativePort}:127.0.0.1\"",
                    $"proxy = \"http://127.0.0.1:{window.Port}\"","noproxy = \"\"",
                    $"url = \"https://{host}:{origin.NativePort}/{proof}\"",
                    "write-out = \"\\n%{http_code} %{http_connect} %{exitcode} %{proxy_used}\\n\"",""});
                using var job=new KernelJob();
                using var pipe=new AnonymousPipeServerStream(PipeDirection.In,HandleInheritability.Inheritable,65536);
                if(pause){
                    origin.DuringTls=new(TaskCreationOptions.RunContinuationsAsynchronously);
                    origin.ContinueTls=new(TaskCreationOptions.RunContinuationsAsynchronously);
                }
                using var child=job.LaunchCurl(exe,dir,Encoding.ASCII.GetBytes(cfg),pipe,p=>{
                    if(unrelated){
                        bool refused=false;
                        try{using var service=job.CheckService(p.Id,parent,exe);}
                        catch(KernelJob.WrongRole){refused=true;}
                        Require(refused);
                        Note("PASS owned child job=matched parent=matched image=matched role=rejected");
                    }else window.AttachFixture(p);
                });
                using var stream=new StreamReader(pipe,Encoding.ASCII);
                try{
                    if(pause){
                        await origin.DuringTls!.Task.WaitAsync(TimeSpan.FromSeconds(8),reviewToken);
                        var waiting=await State("awaiting","ready",serial);
                        Require(waiting.GetProperty("general").GetProperty("pending").GetInt32()==1&&waiting.GetProperty("active").GetInt32()==1);
                        await link.CloseEdge();
                    }
                    await child.WaitForExitAsync(reviewToken);
                }finally{origin.ContinueTls?.TrySetResult();origin.DuringTls=null;}
                if(!unrelated)window.ReleaseFixture(child);
                var lines=(await stream.ReadToEndAsync(reviewToken)).Replace("\r","").TrimEnd('\n').Split('\n');
                Require(lines.Length==2);
                var numbers=lines[1].Split(' ').Select(int.Parse).ToArray();
                Require(numbers.Length==4&&numbers[2]==child.ExitCode&&numbers[3]==1);
                string action=Value(route,"action");
                int accepted=window.Grant.Identity.Authenticated-before;
                bool confirmed=want!="none"&&origin.Confirm(proof,host,want,lines[0]);
                Note($"CHAIN {id} action={action} http={numbers[0]} connect={numbers[1]} exit={numbers[2]} authenticated={accepted} target={origin.Hits-old} signed={(confirmed?1:0)} native={origin.Native-native} probe={station.Hits-probes}");
                Require(origin.Native==native&&station.Hits==probes&&accepted==(unrelated?0:1));
                if(want=="none"){
                    Require(numbers[2]!=0&&numbers[0]==0&&origin.Hits==old&&!confirmed);
                    if(!unrelated&&!pause)Require(numbers[1]==403&&action=="reject");
                }else{
                    Require(numbers[0]==200&&numbers[1]==200&&numbers[2]==0&&origin.Hits==old+1&&confirmed);
                    Require(action==(want=="relay"?"relay":want=="AI1"?"dedicated":"general"));
                }
                await Eventually(()=>window.Grant.Identity.Authenticated==before+accepted&&
                    window.General.Snapshot().Pending+window.Dedicated.Snapshot().Pending+window.Relay.Snapshot().Pending==0);
            }
            async Task Home(EdgeWindow active){
                var before=origin.Hits;
                using var job=new KernelJob();
                using var pipe=new AnonymousPipeServerStream(PipeDirection.In,HandleInheritability.Inheritable,65536);
                var address="http://127.0.0.1:"+active.Port;
                string cfg=string.Join("\n",new[]{"silent","fail","globoff","http1.1","proto = \"=http\"","max-time = 5","retry = 0",
                    "max-filesize = 2048",$"proxy = \"{address}\"","noproxy = \"\"",$"url = \"{address}/\"",
                    "write-out = \"\\n%{http_code} %{proxy_used}\\n\"",""});
                using var child=job.LaunchCurl(exe,dir,Encoding.ASCII.GetBytes(cfg),pipe,active.AttachFixture);
                using var stream=new StreamReader(pipe,Encoding.UTF8);
                await child.WaitForExitAsync(reviewToken);
                active.ReleaseFixture(child);
                var data=(await stream.ReadToEndAsync(reviewToken)).Replace("\r","").TrimEnd('\n').Split('\n');
                Require(child.ExitCode==0&&data.Length==2&&data[1]=="200 1"&&data[0].Contains("这个窗口已接入 DshProxy")&&
                    !data[0].Contains(active.Grant.Password)&&!data[0].Contains(gate.Password)&&origin.Hits==before);
                Note("PASS landing synthetic_curl http=200 body=matched proxy=1 rendered=unknown origin=0");
            }
            await State("waiting","starting",serial);
            await Sample("unrelated",ai,"none",true);
            await Sample("cn",cn,"relay");
            await Sample("steam",store,"G1");
            await Sample("protected",ai,"AI1");
            await Sample("unknown",otherSite,"G1");
            await Sample("downloads",LateName("steamcontent.com.invalid"),"relay");
            await manager.Desktop("select",1);Require(link.Current==1);
            await Sample("switched",otherSite,"G2");
            await Sample("dedicated",ai,"AI1");
            Code(await Commit(await PreviewAction("deny","--domain",cn,"--kind","exact"),"chain-deny"),"committed");
            await Sample("denied",cn,"none");
            Require(gate.Standard==other&&other.Identity!.Authenticated==0);
            await Sample("cancel",otherSite,"none",pause:true);
            var closed=await State("closed","closed",serial);
            Require(Owner(window.Port)==0&&closed.GetProperty("networkGenerations").GetInt32()==9&&
                closed.GetProperty("unauthorized").GetInt32()==1&&closed.GetProperty("policyDenied").GetInt32()==1&&
                closed.GetProperty("rejected").GetInt32()==2&&closed.GetProperty("active").GetInt32()==0&&
                window.General.Snapshot()==new EdgeCounter.Reading(4,3,1,0)&&
                window.Dedicated.Snapshot()==new EdgeCounter.Reading(2,2,0,0)&&window.Relay.Snapshot()==new EdgeCounter.Reading(2,2,0,0));
            Require(gate.Standard==other&&link.Active&&Owner(gate.Port)==Environment.ProcessId);
            window=await link.OpenEdge(true);serial++;
            await Home(window);
            await Sample("reopen",ai,"AI1");
            await manager.Disconnect();
            Require(Owner(window.Port)==0&&Owner(gate.Port)==0&&link.Clean);
            await State("disconnect","closed",serial);
            link.LoseDedicated=true;
            try{await manager.Desktop("connect");}finally{link.LoseDedicated=false;}
            gate=link.Gateway!;Require(gate.Open&&!gate.AiOpen);
            window=await link.OpenEdge(true);serial++;
            await Sample("ai-down",ai,"none");
            await Sample("ordinary-survives",otherSite,"G2");
            manager.Revoke();await link.CloseEdge();
            Require(Owner(window.Port)==0&&link.Active);
            await State("revoke","closed",serial);
            window=await link.OpenEdge(true);serial++;
            // No URL or user agent settings. curl exits with a usage error.
            using(var failedJob=new KernelJob())
            using(var pipe=new AnonymousPipeServerStream(PipeDirection.In,HandleInheritability.Inheritable,65536))
            using(var child=failedJob.LaunchCurl(exe,dir,"silent\n"u8.ToArray(),pipe,window.ObserveFixtureExit)){
                await child.WaitForExitAsync(reviewToken);
                Require(child.ExitCode!=0&&await failedJob.DrainWindow());
            }
            await Eventually(()=>gate.Edge==null);
            Require(Owner(window.Port)==0&&link.Active&&link.EdgeIssue=="process_exit");
            var error=await State("exit","failed",serial);
            Require(Value(error,"issue")=="process_exit"&&error.GetProperty("authorized").GetInt32()==0);
            Note("PASS synthetic_root error=observed closed=true ownerJobEmpty=true target=0 session=alive");
            await manager.Disconnect();
            Require(link.Clean&&origin.Native==0);
            File.Delete(cert);Directory.Delete(dir);
            Note("PASS scope=synthetic_curl browser=not_started sessions=4 rejected_unrelated=1 active_cancel=1 fallback=0");
        }finally{await EndBridge(bridge);}
    }
}
