using DshProxy.Core;
using DshProxy.Desktop.Proxy;
using DshProxy.Runtime;
using System.Net.Sockets;
using System.Text.Json;
using System.Windows.Media;
using static DshProxy.Desktop.Proxy.Wire;
using Coordinator=DshProxy.Desktop.Proxy.Coordinator;

namespace DshProxy.Desktop;
public partial class Shell
{
    async Task VerifyCoexistence(){
        Note("0.20.0 | isolated native paths and explicit proxy | synthetic processes only");
        Require(manager.Lab&&manager.Version==0);
        var ct=reviewToken;
        using var station=new LoopStation();station.Multi();
        foreach(var name in new[]{"G1","G2","AI1"})await station.Add(name,"",ct);
        station.Begin();link.Station=station;
        Require(manager.Edit(station.Lines.Select(x=>Coordinator.New(x.Node,x.Label=="AI1",true,x.Label)).ToList(),"G1","AI1",0));
        await manager.Desktop("connect");
        var gate=link.Gateway!;var core=link.Core!;
        var initial=(manager.Version,manager.Generation,manager.Rules,gate.Blocks,link.Serial);
        void Stable(){
            Require(link.Gateway==gate&&link.Core==core&&core.Intact()&&gate.Open&&gate.AiOpen&&
                link.Current==0&&link.Dedicated==2&&Owner(gate.Port)==Environment.ProcessId&&
                initial==(manager.Version,manager.Generation,manager.Rules,gate.Blocks,link.Serial));
        }
        async Task<TcpClient> Explicit(string host){
            var c=await Connect(gate.Port,Environment.ProcessId,()=>link.Gateway==gate,ct);
            try{await ClientWire.Establish(c,host+":443",gate.Basic,ct);return c;}
            catch{c.Dispose();throw;}
        }
        async Task Native(string label,CoexistenceFixture app){
            (long,long,int,int) Counters(){
                var stats=JsonSerializer.SerializeToElement(gate.Meter.Snapshot(manager.Id,0,2));
                return (stats.GetProperty("upload").GetInt64(),stats.GetProperty("download").GetInt64(),
                    stats.GetProperty("generalConnects").GetInt32(),station.Hits);
            }
            var before=Counters();
            await app.Native();
            Require(before==Counters());
            Note($"PASS native {label} held=1 new=1 udp=1 proxyBytesDelta=0 proxyConnectsDelta=0 signedHitsDelta=0");
        }
        const string steam="store.steampowered.com.invalid";
        using var mcp=await Bridge();
        try{
            Nav.SelectedIndex=0;WaitForPaint();
            await Eventually(()=>gate.Coexist.Presence=="not_seen"&&coexistText?.Text.Contains("本次未见")==true);
            Stable();
            using var general=await Explicit(ExplicitPolicy.Ordinary);
            using var ai=await Explicit(ExplicitPolicy.Private);
            using var store=await Explicit(steam);
            async Task VerifyRoutes(string stage){
                Stable();
                int g=station.CountFor(0),a=station.CountFor(2);
                foreach(var (c,name,idx) in new[]{(general,ExplicitPolicy.Ordinary,0),(ai,ExplicitPolicy.Private,2),(store,steam,0)}){
                    await station.Exchange(c,idx,ct);await station.Separate(gate,idx,ct,name);
                }
                Require(station.CountFor(0)-g==4&&station.CountFor(2)-a==2&&station.CountFor(1)==0);
                Stable();Note($"PASS proxy {stage} held+fresh ordinary=G1 steam=G1 ai=AI1 signatures=6 unchangedSession=true");
            }
            async Task Reports(string signal,int uu,int other){
                await Eventually(()=>gate.Coexist.Presence==signal&&gate.Coexist.Clients==new EntryClients(uu,0,other,0));
                var one=Body(await Cli("status")).GetProperty("coexistence");
                var two=Body(await Tool(mcp,"status",new{})).GetProperty("coexistence");
                Require(one.GetRawText()==two.GetRawText()&&Value(one,"uuProcess")==signal&&
                    Value(one,"entry")=="authenticated_connect_only"&&Value(one,"native")=="unchanged"&&
                    !one.GetProperty("dynamicBypass").GetBoolean()&&Value(one,"handoff")=="unavailable"&&
                    Value(one,"uuAcceleration")=="unknown");
                foreach(var msg in new[]{await Cli("metrics"),await Tool(mcp,"get_metrics",new{})}){
                    var body=Body(msg).GetProperty("coexistence");
                    Require(Value(body,"uuProcess")==signal&&Value(body,"scope")=="authenticated_external_tunnels"&&
                        body.GetProperty("clients").Deserialize<EntryClients>(Request.Format)==new EntryClients(uu,0,other,0));
                }
                Note($"PASS reports signal={signal} externalUU={uu} other={other} acceleration=unknown handoff=unavailable");
            }
            await using(var game=await CoexistenceFixture.Start(false,ct)){
                await Native("newgame-before",game);
                await game.Open(gate);await game.Through(station);
                await VerifyRoutes("before");
                await Reports("not_seen",0,1);
                ToTray(this,new System.Windows.RoutedEventArgs());Require(Backgrounded);
                int first=gate.Coexist.Samples;
                await using(var uu=await CoexistenceFixture.Start(true,ct)){
                    // No foreground UI, management request, probe or process selection on UU startup.
                    await Eventually(()=>gate.Coexist.Presence=="seen");
                    Require(gate.Coexist.Samples>first&&Backgrounded);
                    await Native("newgame-during",game);await Native("uu-during",uu);
                    await game.Through(station);
                    Require(Backgrounded);Stable();
                    Show();WaitForPaint();
                    Require(coexistText?.Text.Contains("检测到 UU")==true);
                    Nav.SelectedIndex=3;WaitForPaint();
                    Note("PASS tray autoSeen=true nativeAndHeld=true noAgentCall=true homeRefreshed=true");
                    await Reports("seen",0,1);
                    int before=station.Hits;
                    await RequestDenied(gate,"ordinary.invalid:443",407,null,ct);
                    await RequestDenied(gate,"cdn.steamcontent.com.invalid:443",403,gate.Basic,ct);
                    using(var malformed=await Connect(gate.Port,Environment.ProcessId,()=>true,ct)){
                        await Send(malformed.GetStream(),$"CONNECT ordinary.invalid:443 HTTP/1.1\r\nHost: probe.invalid:443\r\nProxy-Authorization: Basic {gate.Basic}\r\n\r\n",ct);
                        Require((await Read(malformed.GetStream(),ct,true)).Split(' ')[1]=="403");
                    }
                    Require(station.Hits==before);
                    Note("PASS guards missingAuth=407 protectedSteamCDN=403 mismatch=403 notCountedAsHandoff=true");
                    await uu.Open(gate);
                    await uu.Through(station);await game.Through(station);
                    await VerifyRoutes("during");
                    await Reports("seen",1,1);
                    await Eventually(()=>coexistText?.Text.Contains("1 条 UU")==true);
                    WaitForPaint();SaveScreen("coexist",VisualTreeHelper.GetDpi(Root));
                    Require(coexistText!.Text.Contains("无法转交 UU")&&coexistText.Text.Contains("1 条其他")&&Footer.Text.Contains("合成验证"));
                    Note("PASS explicit syntheticUU=G1 newgame=G1 noForcedDisconnect=true automaticUI=true");
                }
                await Eventually(()=>gate.Coexist.Presence=="not_seen"&&coexistText?.Text.Contains("本次未见")==true);
                await Reports("not_seen",0,1);
                await Native("newgame-after",game);await game.Through(station);
                await VerifyRoutes("after");
            }
            await manager.Disconnect();
            Require(gate.Coexist.Closed&&gate.Coexist.Clients==null&&gate.Coexist.Presence=="unknown"&&link.Clean);
            int stopped=gate.Coexist.Samples;
            Require(Body(await Cli("status")).GetProperty("coexistence").ValueKind==JsonValueKind.Null);
            await using(var uu=await CoexistenceFixture.Start(true,ct)){
                await uu.Native();await manager.Desktop("connect");
                var next=link.Gateway!;
                await Eventually(()=>next!=gate&&next.Coexist.Presence=="seen"&&next.Coexist.Samples>=2);
                Require(next.Open&&next.AiOpen&&next.Coexist.Clients==new EntryClients(0,0,0,0));
                await uu.Native();await station.Separate(next,2,ct,ExplicitPolicy.Private);
                await manager.Disconnect();await uu.Native();
                Require(next.Coexist.Closed&&gate.Coexist.Samples==stopped&&link.Clean&&link.Gateway==null);
                Note("PASS lifecycle alreadyRunning=true nativeAcrossReconnect=true oldSamplesFrozen=true cleared=true");
            }
        }finally{await EndBridge(mcp);}
    }
}
