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
    static string LateName(string zone)=>"v16-"+SwitchCore.RandomHex()[..12].ToLowerInvariant()+"."+zone;
    async Task VerifyStandard(bool secure){
        using var bridge=await Bridge();
        try{
            await using var origin=new AppOrigin{AllowRelay=true};
            using var station=await Lines13(("G1",""),("AI1",""));
            station.Application=origin;
            await manager.Desktop("connect");
            var gate=link.Gateway!;
            Require(gate.Open&&gate.AiOpen&&gate.Standard==null);
            string cn=LateName("bilibili.com.invalid");
            await RequestDenied(gate,cn+":443",403,gate.Basic,reviewToken);
            Require(origin.Hits==0);
            Note("PASS original rejects relay, separate credential off by default");
            var exe=EngineFile.Local(Path.Combine(Environment.SystemDirectory,"curl.exe"));
            using var file=File.OpenRead(exe);
            Require(Convert.ToHexString(SHA256.HashData(file))=="3345339164CF384EFF527B6C3160FEA8D849A4231EC6CA80513E3A739E505168");
            string dir=EngineFile.Local(Path.Combine(captureDir,"curl-"+Guid.NewGuid().ToString("N")));
            Directory.CreateDirectory(dir);
            File.WriteAllText(Path.Combine(dir,"origin.pem"),PemEncoding.WriteString("CERTIFICATE",Convert.FromBase64String(origin.PublicCert)));
            async Task Run(string id,string seed,StandardGrant? grant,int expected,string? old=null){
                var log=new List<(string host,string via,string proof)>();
                int control=station.Hits,before=origin.Hits,native=origin.Native,relay=origin.Relayed;
                string q=SwitchCore.RandomHex();
                string next=seed;
                var secrets=old??grant?.Password;
                var identity=grant?.Identity;
                int attempts=identity?.Attempts??0,auth=identity?.Authenticated??0,data=identity?.Data??0,tls=identity?.Handshakes??0;
                string options="";
                if(identity!=null){
                    string pin=id=="wrong-pin"?"sha256//"+Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)):identity.Pin;
                    string trust=id=="untrusted"?"origin.pem":id is "old-secret" or "blocked"?"second.pem":"entry.pem";
                    options=$"proxy-cacert = \"{trust}\"\nproxy-pinnedpubkey = \"{pin}\"\n";
                }
                origin.Navigate=(nonce,name,via,proof)=>{
                    lock(log){
                        Require(name==next&&q==nonce&&origin.Confirm(nonce,name,via,proof));
                        log.Add((name,via,proof));
                        if(id!="browse")return null;
                        // The origin invents each subsequent URL after receiving the current GET.
                        next=log.Count switch{
                            1=>LateName("bilibili.com.invalid"),2=>LateName("steamcontent.com.invalid"),
                            3=>LateName("store.steampowered.com.invalid"),4=>name,
                            5=>LateName("ai.invalid"),6=>LateName("unknown.invalid"),_=>""};
                        q=SwitchCore.RandomHex();
                        return next==""?null:next+"/"+q;
                    }
                };
                string settings=string.Join("\n",new[]{"silent","fail","globoff","http1.1","location","max-redirs = 8",
                    "proto = \"=https\"","proto-redir = \"=https\"","max-time = 13","connect-timeout = 6",
                    "max-filesize = 256","retry = 0","cacert = \"origin.pem\"",
                    $"resolve = \"*:{origin.NativePort}:127.0.0.1\"",
                    secrets==null?"proxy = \"\"":options+$"proxy = \"{(identity==null?gate.Address:"https://127.0.0.1:"+gate.Port)}\"\nproxy-basic\nproxy-user = \"{grant?.User??"v2-auto"}:{secrets}\"\nnoproxy = \"\"",
                    $"url = \"https://{seed}:{origin.NativePort}/{q}\"",
                    "write-out = \"\\n%{http_code} %{http_connect} %{exitcode} %{num_redirects} %{num_connects} %{proxy_used}\\n\"",""});
                using var job=new KernelJob();
                using var pipe=new AnonymousPipeServerStream(PipeDirection.In,HandleInheritability.Inheritable,65536);
                using var child=job.LaunchCurl(exe,dir,Encoding.ASCII.GetBytes(settings),pipe,p=>origin.Client=p.Id);
                using var output=new StreamReader(pipe,Encoding.ASCII);
                await child.WaitForExitAsync(reviewToken);
                origin.Client=0;
                var lines=(await output.ReadToEndAsync(reviewToken)).Replace("\r","").TrimEnd('\n').Split('\n');
                Require(lines.Length==2);
                var stats=lines[1].Split(' ').Select(int.Parse).ToArray();
                Require(stats.Length==6&&child.ExitCode==stats[2]);
                int count=origin.Hits-before,direct=origin.Native-native,local=origin.Relayed-relay;
                Note($"CURL {id} seeds=1 http={stats[0]} connect={stats[1]} exit={stats[2]} redirects={stats[3]} sockets={stats[4]} proxy={stats[5]} native={direct} relay={local} target={count} probe={station.Hits-control} tlsDenied={grant?.RejectedHello??0}");
                Require(station.Hits==control&&direct==(id=="direct"?1:0)&&stats[5]==(secrets==null?0:1));
                if(identity!=null){
                    var socket=identity.Attempts-attempts;
                    var payload=identity.Data-data;
                    var authenticated=identity.Authenticated-auth;
                    Note($"TLS {id} attempts={socket} handshake={identity.Handshakes-tls} data={payload} authenticated={authenticated} target={count} received={(stats[0]==200?1:0)}");
                    Require(socket>=1&&socket==stats[4]&&authenticated==(expected is 200 or 403?socket:0));
                    if(id is "untrusted" or "wrong-pin"){
                        Require(payload==0&&stats[1]==0&&stats[0]==0&&stats[2]==(id=="wrong-pin"?90:60)&&count==0&&local==0);
                        return;
                    }
                    Require(payload==socket);
                }
                if(expected!=200){
                    Require(stats[1]==expected&&stats[0]==0&&stats[2]!=0&&count==0&&local==0&&log.Count==0);
                    return;
                }
                Require(stats[0]==200&&stats[1]==(id=="direct"?0:200)&&stats[2]==0&&log.Count==count&&lines[0]==log[^1].proof);
                if(id=="direct"){
                    Require(count==1&&log[0].via=="native");return;
                }
                if(id=="browse"){
                    string[] want=["G1","relay","relay","G1","G1","AI1","G1"];
                    Require(count==7&&local==2&&stats[3]==6&&stats[4]==6&&log[3].host==log[4].host&&
                        log.Select(x=>x.host).Distinct().Count()==6&&log.Select(x=>x.via).SequenceEqual(want));
                    Require(grant is {Relay:2,General:3,AI:1}&&grant.Local.Upload>0&&grant.Local.Download>0);
                    for(int i=0;i<log.Count;i++){
                        var x=log[i];
                        var cli=Body(await Cli("explain","--domain",x.host)).GetProperty("standard");
                        var mcp=Body(await Tool(bridge,"explain_route",new{domain=x.host})).GetProperty("standard");
                        string route=x.via switch{"G1"=>"general","AI1"=>"dedicated",_=>"relay"};
                        Require(cli.GetRawText()==mcp.GetRawText()&&Value(cli,"action")==route);
                        Note($"HOP {i+1} route={route} rule={Value(cli,"rule")} via={x.via} receipt={(secure?"verified":x.proof[..12])}");
                    }
                }
            }
            await Run("direct",cn,null,200);
            var auto=link.PermitStandard(secure);
            if(secure){
                auto.Identity!.WritePublic(Path.Combine(dir,"entry.pem"));
                await Run("untrusted",cn,auto,0);
                await Run("wrong-pin",cn,auto,0);
                await Run("wrong-secret",cn,auto,407,SwitchCore.RandomHex());
            }
            await Run("browse",LateName("unknown.invalid"),auto,200);
            await Run("other-process",LateName("ai.invalid"),auto,407);
            link.RevokeStandard();
            if(!secure)await Run("revoked",cn,null,407,auto.Password);
            Code(await Commit(await PreviewAction("deny","--domain",cn,"--kind","exact"),"curl-deny17"),"committed");
            var blocked=link.PermitStandard(secure);
            if(secure){
                // New grant, new identity. A different controlled process may
                // present the previous synthetic password only after verifying it.
                blocked.Identity!.WritePublic(Path.Combine(dir,"second.pem"));
                await Run("old-secret",cn,blocked,407,auto.Password);
            }
            await Run("blocked",cn,blocked,403);
            link.RevokeStandard();
            await RequestDenied(gate,cn+":443",403,gate.Basic,reviewToken);
            using(var live=await App13(gate,ExplicitPolicy.Private,gate.Basic))
                await station.Exchange(live,1,reviewToken);
            Note("PASS original authentication and protected path unchanged");
        }finally{await EndBridge(bridge);}
    }
}
