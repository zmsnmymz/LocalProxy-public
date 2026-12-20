using DshProxy.Core;
using DshProxy.Runtime;
using DshProxy.Desktop.Proxy;
using System.IO;
using System.Text;
using static DshProxy.Desktop.Proxy.Wire;

namespace DshProxy.Desktop;
public partial class Shell
{
    async Task VerifyKeys(){
        using var station=await Lines13(("G1",""),("G2",""),("AI1",""));
        int port;
        using(var busy=Listener()){
            port=Number(busy);
            Require(manager.Edit(manager.Records.ToList(),"G1","AI1",port));
            string denied=await manager.Desktop("connect");
            Require(!link.Active&&link.Clean&&Owner(port)==Environment.ProcessId&&!busy.Pending()&&manager.Port==port);
            Require(denied.Contains("port_in_use")&&link.Message.Contains("设置"));
            Note("PASS port conflict explicit=true silentFallback=false ownerUntouched=true");
        }
        async Task<EntryGate> Start(){
            await manager.Desktop("connect");
            Require(link.Gateway?.Port==port&&link.Gateway.Open&&link.Gateway.AiOpen);
            return link.Gateway!;
        }
        async Task Both(EntryGate entry,string key,int normal){
            using var app=await App13(entry,ExplicitPolicy.Ordinary,key);
            using var ai=await App13(entry,ExplicitPolicy.Private,key);
            await station.Exchange(app,normal,reviewToken);await station.Exchange(ai,2,reviewToken);
        }
        var gate=await Start();
        string first=gate.Basic,secret=gate.Password;
        await Both(gate,first,0);
        Code(await Commit(await SwitchPlan("G2"),"change13"),"committed");
        await Both(gate,first,1);
        Require(!manager.RotateEntry());
        await manager.Disconnect();
        await Both(await Start(),first,1);
        Note("PASS LC17 same application across selection and reconnect signed=6");
        using var bridge=await Bridge();
        try{
            var r=await Tool(bridge,"status",new{});
            var m=await Tool(bridge,"get_metrics",new{});
            foreach(var msg in new[]{r,m,await Cli("status"),await Cli("nodes")}){
                Require(!msg.GetRawText().Contains(secret)&&!msg.GetRawText().Contains(first));
            }
        }finally{await EndBridge(bridge);}
        await manager.Disconnect();
        manager.Store!.Dispose();
        manager.Store=new LocalStore(true);
        Require(manager.Store.State=="ok"&&manager.Store.Book.Head==manager.Version);
        await Both(await Start(),first,1);
        await manager.Disconnect();
        foreach(var f in Directory.GetFiles(LocalStore.Home(true),"*.bin")){
            var bytes=File.ReadAllBytes(f);
            foreach(var enc in new[]{Encoding.ASCII,Encoding.Unicode}){
                string text=enc.GetString(bytes);
                Require(!text.Contains(first)&&!text.Contains(secret));
            }
        }
        Note("PASS reopened fixed-port app key signed=2 noPlaintext=true");
        Require(manager.RotateEntry());
        gate=await Start();
        Require(first!=gate.Basic);
        foreach(string host in new[]{ExplicitPolicy.Ordinary,ExplicitPolicy.Private})
            await RequestDenied(gate,host+":443",407,first,reviewToken);
        await Both(gate,gate.Basic,1);
        Note("PASS revoked old=407+407 newSigned=2");
        await manager.Disconnect();
        Require(manager.Edit(manager.Records.ToList(),"G2","AI1",0));
        await manager.Desktop("connect");var session=link.Gateway!.Basic;
        await manager.Disconnect();await manager.Desktop("connect");
        Require(session!=link.Gateway!.Basic);
        await RequestDenied(link.Gateway,ExplicitPolicy.Ordinary+":443",407,session,reviewToken);
        await manager.Disconnect();
        Note("PASS random remains ephemeral old=407");
    }
    async Task VerifySeven(){
        var source=Path.Combine(AppContext.BaseDirectory,".legacy-v07");
        using(var hold=File.Open(Path.Combine(source,"index.bin"),FileMode.Open,FileAccess.ReadWrite,FileShare.None)){
            Require(!manager.ImportSevenLab()&&manager.Version==0&&manager.Store!.Items.Count==0);
        }
        Note("PASS unavailable synthetic source refused destination unchanged");
        Require(manager.ImportSevenLab()&&manager.Version==1&&!manager.ImportSevenLab());
        var r=manager.Records;
        Require(r.Count==2&&r[0].Id=="G1"&&r[1].Id=="AI1"&&manager.Port==28289&&manager.Rules.Length==1&&
            manager.Id(manager.Selected)=="G1"&&manager.Id(manager.PrivateSelected)=="AI1"&&
            r[0].Value.Profile.Down==180&&r[0].Value.Fingerprint!=null&&r[0].Value.Obfs.Length>0&&
            r[0].Key!="old-key"&&r[1].Key!="old-ai"&&r[0].Value.Auth=="fixture-only");
        var status=Body(await Cli("status"));Require(!status.GetProperty("active").GetBoolean()&&!manager.Permitted);
        Require(Body(await Cli("nodes")).GetProperty("nodes").GetArrayLength()==2);
        Require(!link.Active&&OwnedCore.Running==0&&manager.Store!.Book.Recent.Length==1);
        Note("PASS 0.7 imported once newReferences=true groups=2 port=true rule=true pin=true obfs=true profile=true offline=true noGrants=true");
    }
}
