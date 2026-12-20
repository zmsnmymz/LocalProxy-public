using DshProxy.Core;
using DshProxy.Desktop.Proxy;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using static DshProxy.Desktop.Proxy.Wire;

namespace DshProxy.Desktop;

// Private lab only. Each simulated app holds its own native sockets and can opt
// into one authenticated CONNECT independently. No ports or secrets on argv.
internal sealed class CoexistenceFixture : IAsyncDisposable
{
    readonly TcpListener tcp=Listener();
    readonly UdpClient udp=new(new IPEndPoint(IPAddress.Loopback,0));
    readonly string image;
    readonly CancellationToken ct;
    readonly byte[] source;
    TcpClient? held;
    Process? app;
    bool copied;

    static readonly string ParentImage=Path.Combine(AppContext.BaseDirectory,"DshProxy.exe");
    CoexistenceFixture(bool uu,CancellationToken token){
        image=Path.Combine(AppContext.BaseDirectory,(uu?Coexistence.FixtureName:"newgame-"+Guid.NewGuid().ToString("N"))+".exe");
        source=SHA256.HashData(File.ReadAllBytes(ParentImage));
        ct=token;
    }
    bool OwnCopy()=>SHA256.HashData(File.ReadAllBytes(image)).SequenceEqual(source);
    public static async Task<CoexistenceFixture> Start(bool uu,CancellationToken ct){
        Require(string.Equals(ParentImage,Environment.ProcessPath,StringComparison.OrdinalIgnoreCase));
        var f=new CoexistenceFixture(uu,ct);
        try{
            File.Copy(ParentImage,f.image,false);f.copied=true;
            Require(f.OwnCopy());
            f.app=Process.Start(new ProcessStartInfo(f.image,"--v12-app"){
                UseShellExecute=false,CreateNoWindow=true,RedirectStandardInput=true,RedirectStandardOutput=true
            })!;
            int port=((IPEndPoint)f.udp.Client.LocalEndPoint!).Port;
            Require(await f.Ask($"{Environment.ProcessId} {Number(f.tcp)} {port}")=="ready");
            f.held=await f.tcp.AcceptTcpClientAsync(ct);
            return f;
        }catch{await f.DisposeAsync();throw;}
    }
    async Task<string?> Ask(string line){
        await app!.StandardInput.WriteLineAsync(line);
        return await app.StandardOutput.ReadLineAsync(ct);
    }
    public async Task Native(){
        string q=SwitchCore.RandomHex();
        Require(await Ask("native "+q)=="sent");
        using var fresh=await tcp.AcceptTcpClientAsync(ct);
        foreach(var c in new[]{held!,fresh}){
            int peer=((IPEndPoint)c.Client.RemoteEndPoint!).Port;
            Require(Owner(peer,Number(tcp))==app!.Id && await Read(c.GetStream(),ct)==q);
        }
        await Send(fresh.GetStream(),"ok\n",ct);
        var data=await udp.ReceiveAsync(ct);
        Require(UdpOwner(data.RemoteEndPoint.Port,true)==app!.Id&&Encoding.ASCII.GetString(data.Buffer)==q);
    }
    public async Task Open(EntryGate gate)=>Require(await Ask($"open {gate.Port} {gate.Basic}")=="connected");
    public async Task Through(LoopStation station){
        var q=SwitchCore.RandomHex();
        Require(station.CheckSample(q,await Ask("request "+q)??"",0));
    }
    public async ValueTask DisposeAsync(){
        try{
            if(app!=null){
                using(app){
                    app.StandardInput.Close();
                    using var timeout=new CancellationTokenSource(5000);
                    try{await app.WaitForExitAsync(timeout.Token);}
                    finally{if(!app.HasExited){app.Kill();app.WaitForExit();}}
                    Require(app.ExitCode==0);
                }
            }
        }finally{
            held?.Dispose();udp.Dispose();tcp.Stop();
            if(copied&&OwnCopy())File.Delete(image);
        }
    }
    public static async Task<int> Child(){
        if(!Console.IsInputRedirected||!Console.IsOutputRedirected)return 2;
        try{
            using var timeout=new CancellationTokenSource(TimeSpan.FromSeconds(95));
            var ct=timeout.Token;
            var start=(await Console.In.ReadLineAsync(ct))!.Split(' ');
            int pid=int.Parse(start[0]),local=int.Parse(start[1]),port=int.Parse(start[2]);
            using var parent=Process.GetProcessById(pid);
            bool Same()=>!parent.HasExited&&string.Equals(parent.MainModule!.FileName,ParentImage,StringComparison.OrdinalIgnoreCase);
            Require(start.Length==3&&Same()&&UdpOwner(port,true)==pid);
            using var held=await Connect(local,pid,Same,ct);
            using var udp=new UdpClient(new IPEndPoint(IPAddress.Loopback,0));
            Console.WriteLine("ready");
            TcpClient? stream=null;
            try{
                while(await Console.In.ReadLineAsync(ct) is {} line){
                    var parts=line.Split(' ');
                    if(parts is ["open",var gate,var key]&&stream==null){
                        Require(key.Length<96&&key.All(c=>char.IsAsciiLetterOrDigit(c)||c is '+' or '/' or '='));
                        stream=await Connect(int.Parse(gate),pid,Same,ct);
                        await ClientWire.Establish(stream,ExplicitPolicy.Ordinary+":443",key,ct);
                        Console.WriteLine("connected");continue;
                    }
                    Require(parts.Length==2&&parts[1].Length==36&&parts[1].All(char.IsAsciiHexDigit)&&Same());
                    string q=parts[1];
                    if(parts[0]=="native"){
                        using var fresh=await Connect(local,pid,Same,ct);
                        await Send(held.GetStream(),q+"\n",ct);
                        await Send(fresh.GetStream(),q+"\n",ct);
                        Require(Same()&&UdpOwner(port,true)==pid);
                        await udp.SendAsync(Encoding.ASCII.GetBytes(q),new IPEndPoint(IPAddress.Loopback,port),ct);
                        Console.WriteLine("sent");
                        Require(await Read(fresh.GetStream(),ct)=="ok");
                    }else{
                        Require(parts[0]=="request"&&stream!=null);
                        await Send(stream!.GetStream(),q+"\n",ct);
                        Console.WriteLine(await Read(stream.GetStream(),ct));
                    }
                }
            }finally{stream?.Dispose();}
            return 0;
        }catch{return 2;}
    }
}
