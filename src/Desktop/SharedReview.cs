using System.IO;
using DshProxy.Core;
using System.Diagnostics;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using DshProxy.Desktop.Proxy;
using DshProxy.Runtime;
using static DshProxy.Desktop.Proxy.Wire;

namespace DshProxy.Desktop;
public partial class Shell
{
    StreamWriter journal=null!;
    CancellationToken reviewToken;
    bool countsOnly;
    void Note(string line){
        if(countsOnly&&(line.StartsWith("CLI ",StringComparison.Ordinal)||
            line.StartsWith("MCP ",StringComparison.Ordinal)&&line!="MCP EOF exit=0"))return;
        journal.WriteLine(line);
    }
    bool lowerTool;
    Process LaunchTool(bool mcp,params string[] args){
        var file=mcp?"DshProxy.Mcp.exe":"DshProxy.Cli.exe";
        var start=new ProcessStartInfo(Path.Combine(AppContext.BaseDirectory,lowerTool?file.ToLowerInvariant():file)){
            UseShellExecute=false,StandardOutputEncoding=new System.Text.UTF8Encoding(false,true),StandardInputEncoding=new System.Text.UTF8Encoding(false),CreateNoWindow=true,RedirectStandardInput=true,RedirectStandardOutput=true,RedirectStandardError=true};
        if(!mcp){start.ArgumentList.Add("v2");start.ArgumentList.Add("--json");}
        start.ArgumentList.Add("--lab");
        foreach(var a in args)start.ArgumentList.Add(a);
        return Process.Start(start)!;
    }
    async Task<JsonElement> Cli(params string[] args){
        using var p=LaunchTool(false,args);
        try{
            var line=await p.StandardOutput.ReadToEndAsync(reviewToken);
            await p.WaitForExitAsync(reviewToken);
            Note("CLI "+line.Trim());
            return JsonSerializer.Deserialize<JsonElement>(line);
        }finally{if(!p.HasExited)p.Kill();}
    }
    async Task Eventually(Func<bool> ok){
        for(int i=0;i<1300&&!ok();i++)await Task.Delay(15,reviewToken);
        Require(ok());
    }

    int rpcId;
    async Task<JsonElement> Rpc(Process p,string method,object parameters,bool sendOnly=false){
        var id=++rpcId;
        await p.StandardInput.WriteLineAsync(Request.Json(new{jsonrpc="2.0",id,method,@params=parameters}));
        if(sendOnly)return default;
        string line=await p.StandardOutput.ReadLineAsync(reviewToken)??throw new InvalidDataException("empty protocol");
        var res=JsonSerializer.Deserialize<JsonElement>(line);
        Require(res.GetProperty("jsonrpc").GetString()=="2.0" && res.GetProperty("id").GetInt32()==id);
        return res;
    }
    async Task<Process> Bridge(){
        var p=LaunchTool(true);
        try{
            var init=(await Rpc(p,"initialize",new{protocolVersion="2025-06-18",capabilities=new{},clientInfo=new{name="offline-validation",version="1"}})).GetProperty("result");
            Require(init.GetProperty("protocolVersion").GetString()=="2025-06-18");
            await p.StandardInput.WriteLineAsync(Request.Json(new{jsonrpc="2.0",method="notifications/initialized"}));
            var list=(await Rpc(p,"tools/list",new{})).GetProperty("result").GetProperty("tools");
            Require(list.GetArrayLength()==9);
            Note("MCP initialize "+init.GetRawText()+" tools/list "+string.Join(",",list.EnumerateArray().Select(t=>t.GetProperty("name").GetString())));
            var denied=await Rpc(p,"tools/call",new{name="not_a_tool",arguments=new{}});
            Require(denied.TryGetProperty("error",out _));Note("MCP unknown tool "+denied.GetRawText());
            return p;
        }catch{if(!p.HasExited)p.Kill();p.Dispose();throw;}
    }
    async Task<JsonElement> Tool(Process p,string tool,object args,bool sendOnly=false){
        var res=await Rpc(p,"tools/call",new{name="dshproxy_"+tool,arguments=args},sendOnly);
        if(sendOnly)return default;
        var result=res.GetProperty("result");
        var data=result.GetProperty("structuredContent");
        Require(result.GetProperty("isError").GetBoolean()!=data.GetProperty("ok").GetBoolean());
        Note("MCP "+tool+" "+data.GetRawText());
        return data;
    }
    async Task EndBridge(Process p){
        p.StandardInput.Close();
        await p.WaitForExitAsync(reviewToken);
        Require(p.ExitCode==0 && (await p.StandardOutput.ReadToEndAsync(reviewToken)).Length==0);
        Note("MCP EOF exit=0");
    }
    internal async Task VerifyShared(string flag){
        Directory.CreateDirectory(captureDir);
        using var log=new StreamWriter(Path.Combine(captureDir,flag[2..]+".log")){AutoFlush=true};
        journal=log;countsOnly=flag is "--v19-chain" or "--v20-bus" or "--v22-client" or "--v23-entry"||flag.StartsWith("--v18-",StringComparison.Ordinal);
        using var timeout=new CancellationTokenSource(TimeSpan.FromSeconds(180));reviewToken=timeout.Token;
        EnableTray(false);ShowInTaskbar=false;ShowActivated=false;
        WindowStartupLocation=WindowStartupLocation.Manual;Left=-24400;Top=-24400;
        if(flag is not ("--v19-chain" or "--v20-bus" or "--v22-client" or "--v23-entry"))Show();
        if(countsOnly){
            CheckProductLabels();
            Note($"PASS product={ProductVersion} title=matched sidebar=matched");
        }
        if(flag=="--v07-trust")await CreateTrustFixture();
        if(flag!="--v06-first"){
            ActivateOwner(true);
            try{
                if(flag=="--v23-entry")await VerifySessionEntry();
                else if(flag=="--v22-client")await VerifyClientPac();
                else if(flag=="--v20-bus")await VerifyBus();
                else if(flag=="--v19-chain")await VerifyEdgeChain();
                else if(flag is "--v17-standard" or "--v18-secure")await VerifyStandard(flag=="--v18-secure");
                else if(flag is "--v18-client" or "--v18-port" or "--v18-revoke")await VerifyStandardClient(flag,true);
                else if(flag is "--v17-client" or "--v17-port" or "--v17-revoke")await VerifyStandardClient(flag);
                else if(flag is "--v16-session" or "--v16-port")await VerifySession(flag=="--v16-port");
                else if(flag=="--v15-curl")await VerifyCurl();
                else if(flag=="--v14-routes")await VerifyApplication();
                else if(flag.StartsWith("--v06-s",StringComparison.Ordinal))await ManagedSuite(flag[6..]);
                else if(flag.StartsWith("--v13-",StringComparison.Ordinal))await VerifyThirteen(flag);
                else if(flag=="--v12-coexist")await VerifyCoexistence();
                else if(flag is "--v08-download" or "--v09-entry")await VerifyDownloads(flag=="--v09-entry");
                else if(flag=="--v07-create")await SaveTrustFixture();
                else if(flag=="--v07-trust")await VerifyTrustFixture();
                else if(flag=="--v07-fault")await VerifyGroupIsolation();
                else if(flag=="--v07-upgrade")await VerifyUpgrade();

                else await StorageSuite(flag);
            }finally{
                await manager.Disconnect();
                trustStation?.Dispose();trustSix?.Dispose();
                Note($"FINAL cores={OwnedCore.Running} clean={link.Clean}");if(!leaving)Close();
            }
            return;
        }
        using var station=new LoopStation();
        try{
            manager.Listen(true);
            station.Multi();
            await station.Add("G1","",reviewToken);
            await station.Add("G2","",reviewToken);
            await station.Add("AI1","",reviewToken);
            station.Begin();link.Station=station;
            link.Layout=new(new(policy,true),[2],2,0,[],station.Ports);
            link.Trace=Note;
            personal.AddRange(station.Lines.Select(x=>x.Node));chosen=0;
            manager.Version=1;manager.Generation=1;
            PaintPage();WaitForPaint();Press(Power);await Eventually(()=>link.Current==0&&!link.Busy);
            int pid=link.Core!.OwnerProcess.Pid;
            var gate=link.Gateway!;
            for(int i=0;i<2;i++){
                if(i==1){
                    link.InFlight=new(TaskCreationOptions.RunContinuationsAsynchronously);link.Continue=new(TaskCreationOptions.RunContinuationsAsynchronously);
                    Nav.SelectedIndex=1;WaitForPaint();
                    Press(TestControl<Button>(Extra,"Line1"));
                    await link.InFlight.Task.WaitAsync(reviewToken);
                    Note("during "+await station.Separate(gate,2,reviewToken,ExplicitPolicy.Private));
                    link.Continue.TrySetResult();await Eventually(()=>link.Current==1&&!link.Busy);
                }
                int hits=station.Hits;
                var status=await Cli("status");
                Require(status.GetProperty("instance").GetString()==manager.Instance && status.GetProperty("version").GetInt32()==manager.Version
                    && status.GetProperty("data").GetProperty("general").GetString()==manager.Id(i)
                    && link.Core.OwnerProcess.Pid==pid && OwnedCore.Running==4 && station.Hits==hits);
                using(var bridge=await Bridge()){
                    var same=await Tool(bridge,"status",new{});
                    Require(same.GetProperty("instance").GetString()==manager.Instance && same.GetProperty("data").GetProperty("general").GetString()==manager.Id(i));
                    await EndBridge(bridge);
                }
                Require(station.Hits==hits);
                Require(link.Dedicated==2 && await link.Core.ReadGroup(true,reviewToken)==2);
                Note("dedicated "+await station.Separate(gate,2,reviewToken,ExplicitPolicy.Private));
                Note($"desktop and CLI agree; CLI exited; same kernel; independent request {await station.Separate(gate,i,reviewToken)}");
            }
            await link.Stop();Require(link.Clean&&Owner(gate.Port)==0);
        }finally{
            manager.Dispose();await link.Stop();station.Dispose();Note($"released cores={OwnedCore.Running} clean={link.Clean}");Close();
        }
    }
}
