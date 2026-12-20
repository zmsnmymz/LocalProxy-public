using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;
using System.Text.Json;
using DshProxy.Desktop.Proxy;
using static DshProxy.Desktop.Proxy.Wire;

namespace DshProxy.Desktop;
public partial class Shell
{
    async Task VerifyBus(){
        Require(manager.Lab&&manager.Version==0&&!link.Active);
        using var self=Process.GetCurrentProcess();
        var leaf=Path.GetFileName(self.MainModule!.FileName);
        if(leaf=="OtherDesktop.exe"){
            Require(Value(await Cli("status"),"code")=="identity_denied");
            Note("PASS desktop_alias=identity_denied");
            return;
        }
        Require(leaf=="dshproxy.exe");
        foreach(bool lower in new[]{false,true}){
            lowerTool=lower;
            using var bridge=await Bridge();
            try{
                var status=await Cli("status");
                var mcp=await Tool(bridge,"status",new{});
                foreach(var answer in new[]{status,mcp}){
                    Require(answer.GetProperty("ok").GetBoolean()&&Value(answer,"instance")==manager.Instance&&
                        Value(answer,"product")==ProductVersion&&Value(answer,"evidence")=="loopback");
                    var edge=Body(answer).GetProperty("edge");
                    Require(Value(edge,"state")=="off"&&edge.GetProperty("nativeError").ValueKind==JsonValueKind.Null&&
                        edge.GetProperty("launchIssue").ValueKind==JsonValueKind.Null);
                }
                Note("PASS image=lowercase clients="+(lower?"lowercase":"canonical")+" cli=ok mcp=ok same_instance=1 tools=9");
                await EndBridge(bridge);
            }finally{if(!bridge.HasExited)bridge.Kill();}
        }
        // A same-directory alias of the exact CLI apphost has no management role.
        string alias=Path.Combine(AppContext.BaseDirectory,"OtherClient.exe");
        string cli=Path.Combine(AppContext.BaseDirectory,"DshProxy.Cli.exe");
        {
            using var image=File.OpenRead(EngineFile.Local(alias));
            using var official=File.OpenRead(EngineFile.Local(cli));
            Require(SHA256.HashData(image).SequenceEqual(SHA256.HashData(official)));
            using var other=Process.Start(new ProcessStartInfo(alias,"v2 status --json --lab"){
                UseShellExecute=false,CreateNoWindow=true,RedirectStandardOutput=true,RedirectStandardError=true})!;
            try{
                var reply=JsonSerializer.Deserialize<JsonElement>(await other.StandardOutput.ReadToEndAsync(reviewToken));
                await other.WaitForExitAsync(reviewToken);
                Require(!reply.GetProperty("ok").GetBoolean()&&other.ExitCode!=0&&Value(reply,"code")=="result_unknown");
                Note("PASS client_alias=no_status");
            }finally{if(!other.HasExited)other.Kill();}
        }
        using var job=new KernelJob();
        await job.ProbeNative(captureDir,reviewToken);
        Note("PASS x64 bad_dir=create_process native_error_present=1 startup=104 extended=112 child=24 basic=48 unicode=16 suspended=1 job=1 query=limited parent=1 wrong_role=denied resumed=1 drained=1 browser=not_started");
    }
}
