using DshProxy.Core;
using DshProxy.Runtime;
using DshProxy.Desktop.Proxy;
using System.Diagnostics;
using System.IO;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json;
using static DshProxy.Desktop.Proxy.Wire;
using Coordinator=DshProxy.Desktop.Proxy.Coordinator;

namespace DshProxy.Desktop;
public partial class Shell
{
    async Task VerifyThirteen(string flag){
        Require(manager.Lab&&!link.Active&&manager.Version==0);
        Note("0.15.0 | isolated "+flag[6..]+" | self-owned synthetic loopback");
        switch(flag){
            case "--v13-stop":await LockedStops();return;
            case "--v13-paths":await VerifyPaths();return;
            case "--v13-keys":await VerifyKeys();return;
            case "--v13-upgrade":await VerifySeven();return;
            default:throw new InvalidOperationException();
        }
    }
    async Task<LoopStation> Lines13(params (string label,string error)[] rows){
        var station=new LoopStation();
        try{
            station.Multi();
            foreach(var x in rows)await station.Add(x.label,x.error,reviewToken);
            station.Begin();link.Station=station;
            var items=station.Lines.Select(x=>Coordinator.New(x.Node,x.Label=="AI1",true,x.Label)).ToList();
            Require(manager.Edit(items,"G1",items.Any(x=>x.Dedicated)?"AI1":null,0));
            return station;
        }catch{station.Dispose();throw;}
    }
    async Task<TcpClient> App13(EntryGate gate,string name,string? credential=null){
        var client=await Connect(gate.Port,Environment.ProcessId,()=>link.Gateway==gate,reviewToken);
        try{await ClientWire.Establish(client,name+":443",credential??gate.Basic,reviewToken);return client;}
        catch{client.Dispose();throw;}
    }
    async Task LockedStops(){
        using var station=await Lines13(("G1",""),("AI1",""));
        using var bridge=await Bridge();
        try{
            int v=manager.Version;
            var path=Path.Combine(LocalStore.Home(true),"index.bin");
            foreach(var channel in new[]{"desktop","cli","mcp"}){
                await manager.Desktop("connect");var gate=link.Gateway!;
                using var held=await App13(gate,ExplicitPolicy.Private);
                await station.Exchange(held,1,reviewToken);
                var saved=SHA256.HashData(File.ReadAllBytes(path));
                using(var hold=File.Open(path,FileMode.Open,FileAccess.ReadWrite,FileShare.None)){
                    if(channel=="desktop")await StopSession();
                    else if(channel=="cli"){
                        var p=await PreviewAction("disconnect");Code(await Commit(p,"stop-cli"),"disconnected");
                        Code(await Cli("apply","--plan",p,"--requestId","stop-cli"),"disconnected");
                    }else{
                        var p=Body(await Tool(bridge,"preview_changes",new{version=v,action="disconnect"}));
                        var plan=Value(p,"plan");Require(manager.Approve(plan,"mcp"));
                        Code(await Tool(bridge,"apply_changes",new{plan,requestId="stop-mcp"}),"disconnected");
                    }
                    Require(!link.Active&&link.Clean&&Owner(gate.Port)==0&&link.Gateway==null);
                }
                Require(saved.SequenceEqual(SHA256.HashData(File.ReadAllBytes(path)))&&manager.Version==v&&manager.Store!.State=="ok");
                Note("PASS locked "+channel+" released=true unchanged=true");
            }
        }finally{await EndBridge(bridge);}
    }
}
