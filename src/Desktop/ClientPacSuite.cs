using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Security.Cryptography;
using System.Text;
using DshProxy.Core;
using DshProxy.Desktop.Proxy;
using static DshProxy.Desktop.Proxy.Wire;

namespace DshProxy.Desktop;

public partial class Shell
{
    async Task VerifyClientPac(){
        Require(manager.Lab&&manager.Version==0&&!link.Active);
        var exe=EngineFile.Local(Path.Combine(Environment.SystemDirectory,"curl.exe"));
        using var image=File.OpenRead(exe);
        Require(Convert.ToHexString(SHA256.HashData(image))=="3345339164CF384EFF527B6C3160FEA8D849A4231EC6CA80513E3A739E505168");
        Note($"SCOPE curl={FileVersionInfo.GetVersionInfo(exe).FileVersion} profile=private resolver=WinHttpGetProxyForUrlEx builtinPac=false");
        await using var origin=new AppOrigin();
        using var station=await Lines13(("G1",""),("G2",""),("AI1",""));
        station.Application=origin;
        int fixedPort;
        using(var r=Listener())fixedPort=Number(r);
        Require(manager.Edit(manager.Records.ToList(),"G1","AI1",fixedPort));
        await manager.Desktop("connect");
        Require(link.Gateway is {Open:true,AiOpen:true,Standard:null}&&link.Gateway.Port==fixedPort);
        string dir=EngineFile.Local(Path.Combine(captureDir,"app-"+Guid.NewGuid().ToString("N")));
        Directory.CreateDirectory(dir);
        File.WriteAllText(Path.Combine(dir,"origin.pem"),PemEncoding.WriteString("CERTIFICATE",Convert.FromBase64String(origin.PublicCert)));
        await using var pac=new ClientResolver(policy,manager.Rules,origin.NativePort);
        string bypass=await pac.NativeProfile(reviewToken);
        Note($"PROFILE nativeZones={bypass.Split(',').Length} downloads={pac.Hits} owner=prebound app=one_child tls=private_pin");
        Require(bypass=="bilibili.com.invalid,steamcontent.com.invalid"&&pac.Hits>0);
        int serial=0;
        string ai=LateName("ai.invalid"),cn=LateName("bilibili.com.invalid"),ordinary=LateName("unknown.invalid");
        string download=LateName("steamcontent.com.invalid");
        StandardGrant Issue(){
            link.RevokeStandard();
            var fresh=link.PermitStandard(true,new ClientPermit(origin,pac));
            Require(!fresh.Persistent);
            fresh.Identity!.WritePublic(Path.Combine(dir,$"grant{++serial}.pem"));
            return fresh;
        }
        async Task Run(string id,string seed,StandardGrant ticket,string[] want,int code=200,
                       bool approve=true,Func<Task>? change=null,int pause=1,bool retry=false){
            Require(ticket==link.Standard&&ticket.Permit!=null&&ticket.Identity!=null&&link.Gateway?.Port==fixedPort);
            var tls=ticket.Identity!;var permit=ticket.Permit!;
            int tlsCount=tls.Attempts,hello=tls.Handshakes,auth=tls.Authenticated,payloadBefore=tls.Data;
            int accepted=origin.Accepted,native=origin.Native,app=origin.Hits,control=station.Hits;
            int g=ticket.General,a=ticket.AI,d=ticket.Denied,choices=permit.Choices.Count,refused=permit.Refused;
            int extra=0;
            Note("BEGIN "+id);
            var hops=new List<(string host,string via,string signature)>();
            string next=seed,q=SwitchCore.RandomHex();
            void Hold(){
                origin.Waiting=new(TaskCreationOptions.RunContinuationsAsynchronously);
                origin.Resume=new(TaskCreationOptions.RunContinuationsAsynchronously);
            }
            if(change!=null&&pause==1)Hold();
            var reached=new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            if(change!=null&&pause==1)reached=origin.Waiting!;
            origin.Navigate=(nonce,name,via,proof)=>{
                lock(hops){
                    Require(name==next&&nonce==q&&origin.Confirm(nonce,name,via,proof));
                    hops.Add((name,via,proof));
                    // The application gets only the seed. All subsequent names and
                    // nonces are created here, after the preceding request arrived.
                    next=id=="mixed"?hops.Count switch{
                        1=>LateName("bilibili.com.invalid"),2=>LateName("steamcontent.com.invalid"),
                        3=>LateName("ai.invalid"),4=>name,5=>LateName("store.steampowered.com.invalid"),
                        6=>LateName("unknown.invalid"),_=>""}
                        :id is "reconnect" or "exit"&&hops.Count==1?LateName("ai.invalid")
                        :id is "stale" or "retire"&&hops.Count==1?LateName("bilibili.com.invalid"):"";
                    if(change!=null&&pause>1&&hops.Count+1==pause){
                        Hold();origin.Waiting=reached;
                    }
                    q=SwitchCore.RandomHex();
                    return next==""?null:next+"/"+q;
                }
            };
            string pin=id=="wrong-pin"?"sha256//"+Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)):tls.Pin;
            string password=id=="wrong-key"?SwitchCore.RandomHex():ticket.Password;
            string settings=string.Join("\n",new[]{"silent","fail","globoff","http1.1","location","max-redirs = 8",
                "proto = \"=https\"","proto-redir = \"=https\"","max-time = 16","connect-timeout = 5",
                "max-filesize = 256",retry?"retry = 1\nretry-delay = 1\nretry-all-errors":"retry = 0",
                "cacert = \"origin.pem\"",$"resolve = \"*:{origin.NativePort}:127.0.0.1\"",
                $"proxy-cacert = \"grant{serial}.pem\"",$"proxy-pinnedpubkey = \"{pin}\"",
                $"proxy = \"https://127.0.0.1:{fixedPort}\"","proxy-basic",$"proxy-user = \"{ticket.User}:{password}\"",
                $"noproxy = \"{bypass}\"",$"url = \"https://{seed}:{origin.NativePort}/{q}\"",
                "write-out = \"\\n%{http_code} %{http_connect} %{exitcode} %{num_redirects} %{num_connects} %{proxy_used} %{num_retries}\\n\"",""});
            using var job=new KernelJob();
            using var pipe=new AnonymousPipeServerStream(PipeDirection.In,HandleInheritability.Inheritable,65536);
            using var child=job.LaunchCurl(exe,dir,Encoding.ASCII.GetBytes(settings),pipe,p=>{
                if(approve){permit.Approve(p,job);origin.Client=p.Id;}
            });
            using var output=new StreamReader(pipe,Encoding.ASCII);
            var exit=child.WaitForExitAsync(reviewToken);
            try{
                if(change!=null){
                    try{
                        Require(await Task.WhenAny(exit,reached.Task)==reached.Task);
                        Require(!child.HasExited&&permit.Owns(child.Id));
                        int prior=station.Hits;
                        await change();
                        if(id is "retire" or "cancel"){
                            await exit.WaitAsync(TimeSpan.FromSeconds(5),reviewToken);
                            Require(origin.Resume is {Task.IsCompleted:false}&&(id!="retire"||permit.ProfileWithdrawn));
                        }
                        extra=station.Hits-prior;
                    }finally{
                        origin.Waiting=null;
                        // Release the held origin only after observing the client exit.
                        // No response is generated for a revoked in-flight request.
                        if(id is "cancel" or "retire")origin.Resume?.TrySetCanceled();
                        else origin.Resume?.TrySetResult();
                    }
                }
                await exit;
            }finally{origin.Client=0;origin.Navigate=null;}
            var lines=(await output.ReadToEndAsync(reviewToken)).Replace("\r","").TrimEnd('\n').Split('\n');
            if(id=="retire"){
                Note($"RETIRE exit={child.ExitCode} closed={child.HasExited} detached={link.Standard==null} native={origin.Native-native} target={origin.Hits-app} accepted={origin.Accepted-accepted} control={station.Hits-control} outputLines={lines.Length} empty={lines is [""]}");
                Require(child.HasExited&&link.Standard==null&&origin.Hits-app==1&&
                    origin.Native-native==1&&origin.Accepted-accepted==1&&station.Hits==control&&
                    tls.Attempts==tlsCount&&lines is [""]);
                Note("RETIRED changed=local jobClosed=1 beforeRedirect=1 firstNative=1 nextTarget=0 exit=observed");
                return;
            }
            Require(lines.Length==2);
            var s=lines[1].Split(' ').Select(int.Parse).ToArray();
            Require(s.Length==7&&child.ExitCode==s[2]);
            var decisions=permit.Choices.Skip(choices).ToArray();
            int requests=origin.Hits-app,connections=origin.Accepted-accepted,direct=origin.Native-native;
            int ordinary=ticket.General-g,privateCount=ticket.AI-a,denied=ticket.Denied-d;
            int tries=tls.Attempts-tlsCount,done=tls.Handshakes-hello,payload=tls.Data-payloadBefore,authenticated=tls.Authenticated-auth;
            int confirmed=hops.Count>0&&lines[0]==hops[^1].signature?1:0;
            int noOwner=permit.Refused-refused,probe=station.Hits-control-extra;
            Note($"CURL {id} http={s[0]} connect={s[1]} exit={s[2]} redirects={s[3]} sockets={s[4]} proxy={s[5]} retries={s[6]} tls={tries} handshake={done} payload={payload} auth={authenticated} unapproved={noOwner} denied={denied} general={ordinary} dedicated={privateCount} native={direct} targetTls={connections} target={requests} signed={hops.Count} received={confirmed} probe={probe} control={extra}");
            foreach(var row in decisions)
                Note($"WIN {id} class={SessionFixture.Kind(row.Host)} answer={row.Windows} policy={row.Expected} allowed={(row.Windows==row.Expected&&row.Windows is "general" or "dedicated"?1:0)}");
            Require(probe==0&&requests==want.Length&&origin.Relayed==0&&ticket.Relay==0&&pac.Stray==0);
            Require(direct==want.Count(x=>x=="native")&&authenticated<=payload&&payload<=done&&done<=tries);
            Require(s[6]==(retry?1:0)&&s[5]==(id is "native" or "stale"?0:1));
            if(code==200)Require(s[0]==200&&s[2]==0&&confirmed==1&&hops.Count==requests&&hops.Select(x=>x.via).SequenceEqual(want));
            else{
                Require(s[2]!=0&&confirmed==0&&s[0]!=200);
                if(code!=0)Require(s[1]==code);
                if(requests>0)Require(origin.LastPeer==want[^1]);
            }
            if(id=="mixed")Require(s[3]==6&&s[4]==6&&connections==6&&hops[3].host==hops[4].host&&
                authenticated==4&&decisions.Length==4&&ordinary==3&&privateCount==1&&extra==1&&hops.Select(x=>x.host).Distinct().Count()==6);
            if(id is "unapproved" or "replay")Require(authenticated==0&&noOwner==1);
            if(id=="wrong-key")Require(authenticated==0&&noOwner==0&&payload==1);
            if(id=="wrong-pin")Require(payload==0&&s[2]==90);
            if(id is "swap" or "missing")Require(decisions is [var refusal]&&refusal.Windows!=refusal.Expected&&
                denied==1&&ordinary+privateCount==0&&authenticated==1);
            if(id=="swap")Require(decisions[0].Windows=="general"&&decisions[0].Expected=="dedicated");
            if(id=="missing")Require(decisions[0].Windows=="refuse"&&pac.Missing>0);
            if(id is "rule" or "ai-off" or "general-off")Require(denied==1&&decisions.Length==0);
            if(id=="cancel")Require(authenticated==1&&privateCount==1&&requests==1&&hops.Count==0);
            if(id is "reconnect" or "exit")Require(authenticated==0&&connections==1&&s[3]==1);
            if(id=="retry")Require(authenticated==2&&denied==2&&payload==2);
            if(requests==0)Require(connections==0);
            for(int i=0;i<hops.Count;i++){
                var hop=hops[i];
                var answer=await pac.Resolve(hop.host,reviewToken);
                string observed=hop.via switch{"native"=>"native","AI1"=>"dedicated",_=>"general"};
                if(id=="stale"&&i==1){
                    Require(answer=="refuse"&&observed=="native");
                    Note("GAP remoteChange=1 oldProfile=1 wanted=refuse delivered=native affected=1");
                }else Require(answer==observed);
                Note($"HOP {id} number={i+1} class={SessionFixture.Kind(hop.host)} windowsCheck={answer} peer={hop.via} signed=1");
            }
        }

        var first=Issue();
        await Run("unapproved",ai,first,[],407,false);
        await Run("mixed",ordinary,first,["G1","native","native","AI1","AI1","G2","G2"],
            change:async()=>{await manager.Desktop("select",1);Require(link.Current==1);},pause:4);
        await Run("replay",ai,first,[],407,false);
        await Run("native",cn,Issue(),["native"]);
        // Negative control: changing only the PAC source cannot recall a
        // bypass already copied into the child. Only synthetic traffic here.
        const string zone="bilibili.com.invalid";
        await Run("stale",download,Issue(),["native","native"],change:async()=>{
            pac.Publish(alternate:[new(zone,"suffix")]);
            Require(await pac.Resolve(zone,reviewToken)=="refuse");
        });
        pac.Publish();
        await Run("retire",download,Issue(),["native"],0,change:async()=>{
            Code(await Commit(await PreviewAction("deny","--domain",zone,"--kind","suffix"),"client-stop22"),"committed");
        });
        Code(await Commit(await PreviewAction("remove","--domain",zone,"--kind","suffix"),"client-undo22"),"committed");
        await Run("wrong-pin",ai,Issue(),[],0);
        await Run("wrong-key",ai,Issue(),[],407);
        pac.Publish(swap:true);
        await Run("swap",ai,Issue(),[],403);
        pac.Publish(absent:true);
        await Run("missing",ai,Issue(),[],403);
        pac.Publish();
        await Run("recovered",ai,Issue(),["AI1"]);
        Code(await Commit(await PreviewAction("deny","--domain",ordinary,"--kind","exact"),"client-deny22"),"committed");
        await Run("rule",ordinary,Issue(),[],403);
        await Run("retry",ordinary,Issue(),[],403,retry:true);
        Code(await Commit(await PreviewAction("remove","--domain",ordinary,"--kind","exact"),"client-free22"),"committed");
        await Run("removed",ordinary,Issue(),["G2"]);
        await Run("cancel",ai,Issue(),["AI1"],0,change:()=>{manager.Revoke();return Task.CompletedTask;});
        await Run("reconnect",cn,Issue(),["native"],0,change:async()=>{
            await manager.Disconnect();Require(link.Standard==null&&Owner(fixedPort)==0);
            await manager.Desktop("connect");
            var replacement=Issue().Identity!;
            Require(link.Gateway!.Port==fixedPort&&replacement.Attempts==0);
        });
        Require(link.Standard!.Identity is {Attempts:1,Data:0,Authenticated:0});
        Note("PASS reconnect new_identity=1 attempts=1 payload=0 auth=0");
        await Run("new",ai,Issue(),["AI1"]);
        await manager.Disconnect();
        link.LoseDedicated=true;
        try{await manager.Desktop("connect");}finally{link.LoseDedicated=false;}
        Require(link.Gateway is {Open:true,AiOpen:false});
        await Run("ai-off",ai,Issue(),[],403);
        await Run("general-ok",ordinary,Issue(),["G2"]);
        await manager.Disconnect();
        await manager.Desktop("connect");
        link.Fault=Inject.LostBoth;
        await manager.Desktop("select",0);
        Require(link.Isolated&&link.Gateway is {Open:false,AiOpen:true});
        await Run("general-off",ordinary,Issue(),[],403);
        await Run("ai-ok",ai,Issue(),["AI1"]);
        await manager.Desktop("select",0);Require(link.Current==0);
        var closed=new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        Closed+=(_,_)=>closed.TrySetResult();
        await Run("exit",cn,Issue(),["native"],0,change:async()=>{
            Close();await closed.Task.WaitAsync(reviewToken);
            Require(!link.Active&&link.Clean&&Owner(fixedPort)==0&&link.Standard==null);
        });
        Require(pac.Stray==0&&origin.Relayed==0&&manager.Rules.Length==0);
        Note($"PASS sessions={serial} markerConnections={pac.Stray} relay={origin.Relayed} pacDownloads={pac.Hits} missing={pac.Missing} protectedFallback=0 staleBypass=1 systemMigration=blocked");
    }
}
