using DshProxy.Core;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Authentication;
using static DshProxy.Desktop.Proxy.Wire;

namespace DshProxy.Desktop.Proxy;
internal sealed partial class EntryGate
{
    internal volatile StandardGrant? Standard;
    internal Task ServeSession(SessionEntry entry,StandardGrant grant,string[] rows,Stream stream,int peer,
        CancellationToken ct,CancellationToken budget){
        Require(Applications==entry&&entry.Owns(grant,peer));
        return ServeStandard(grant,rows,rows[0].Split(' '),stream,peer,ct,budget,entry);
    }

    async Task ServeStandard(StandardGrant grant,string[] rows,string[] req,Stream app,int peer,
        CancellationToken stopToken,CancellationToken budget,SessionEntry? entry=null){
        using var flow=CancellationTokenSource.CreateLinkedTokenSource(stopToken);
        using var preparing=CancellationTokenSource.CreateLinkedTokenSource(flow.Token,budget);
        var ct=preparing.Token;
        int id=0;
        Meter? meter=null;
        EdgeCounter.Flight? flight=null;
        var window=Edge;
        bool browser=window!=null&&window.Grant==grant;
        PathWindow.Exchange? exchange=null;
        try{
            var routing=core.Routing??throw new InvalidDataException();
            string authority=req.Length==3?req[1]:"";
            var h=Host.Parse(authority);
            string host=h.Name??"";
            var lab=grant.Lab;
            int targetPort=lab?.NativePort??443;
            var rules=Blocks;
            var verdict=routing.Application.DecideStandard(host,rules,Open&&General>=0,AiOpen&&Ai>=0);
            bool relay=verdict.Action=="relay",ai=verdict.Action=="dedicated";
            bool valid=ExplicitRequest.Valid(rows)&&h.Kind==HostKind.Domain&&h.Port==targetPort&&
                authority.Equals(host+":"+targetPort,StringComparison.OrdinalIgnoreCase)&&
                routing.Policy.Test==(lab!=null)&&(routing.Ports!=null)==(lab!=null)&&
                (lab==null||SessionFixture.Kind(host)!=""||host=="sub.ordinary.invalid")&&
                (relay||verdict.Action is "general" or "dedicated"&&
                 routing.Policy.Decide(host,rules,routing.Dedicated.Length!=0).Action==verdict.Action);
            // The isolated client needs both decisions. A DIRECT instruction here is
            // never an invitation to dial for the application or try another path.
            if(valid&&grant.Permit is {} permit)
                valid=await permit.Allow(host,verdict.Action,ct);
            if(!valid){
                Interlocked.Increment(ref grant.Denied);
                await Send(app,"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",ct);return;
            }
            int node=ai?Ai:General;
            bool Approved()=>entry==null?(browser?window!.Attached:Standard==grant):
                Applications==entry&&entry.Owns(grant,peer);
            void Current(){
                ct.ThrowIfCancellationRequested();
                Require(Approved()&&Blocks==rules&&
                    (grant.Permit==null||grant.Permit.Owns(Owner(peer,Port)))&&core.Intact()&&Owner(Port)==Environment.ProcessId&&
                    (relay?Open||AiOpen:ai?AiOpen&&node==Ai:Open&&node==General));
            }
            if(!grant.Attach(flow,host))return;
            Current();
            await Send(app,"HTTP/1.1 200 Connection established\r\n\r\n",ct);
            byte[] hello;
            try{hello=await HelloReader.Capture(app,host,ct);}
            catch(Exception e)when(e is AuthenticationException or IOException or InvalidDataException){
                Interlocked.Increment(ref grant.RejectedHello);return;
            }
            Current();
            if(browser)flight=(relay?window!.Relay:ai?window!.Dedicated:window!.General).Begin();
            using var upstream=relay?await Relay():await core.Dial(routing.Map(host),ct);
            Current();
            var remote=upstream.GetStream();
            meter=relay?grant.Local:Meter;
            if(relay){
                id=meter.Begin(-1,false,false,peer);
                Interlocked.Increment(ref grant.Relay);
            }
            else{
                if(ai)Interlocked.Increment(ref grant.AI);
                else Interlocked.Increment(ref grant.General);
                id=Meter.Begin(node,ai,false,peer);
                exchange=new(ai?PrivateWindow:OrdinaryWindow);
                exchange.Seen(true);
            }
            await remote.WriteAsync(hello,ct);
            meter.Prefix(hello.Length);
            var up=meter.Pump(app,remote,true,flow.Token,exchange);
            var down=meter.Pump(remote,app,false,flow.Token,exchange,flight);
            await Task.WhenAny(up,down);flow.Cancel();
            await Task.WhenAll(up,down);

            async Task<TcpClient> Relay(){
                // There is no hostname re-resolution at connect time. Never
                // attempt another address, proxy, family or fallback on failure.
                if(lab!=null)return await Connect(lab.NativePort,Environment.ProcessId,
                    ()=>Approved()&&lab==grant.Lab,ct);
                var addresses=await Dns.GetHostAddressesAsync(host+".",ct);
                var local=NetworkInterface.GetAllNetworkInterfaces().SelectMany(n=>n.GetIPProperties().UnicastAddresses).Select(x=>x.Address);
                Require(SessionAddress.SafeSet(addresses,local));
                Current();
                var socket=new TcpClient(addresses[0].AddressFamily);
                try{
                    await socket.ConnectAsync(addresses[0],443,ct);
                    return socket;
                }catch{socket.Dispose();throw;}
            }
        }catch(Exception e)when(e is IOException or SocketException or OperationCanceledException or UnauthorizedAccessException or
            ObjectDisposedException or InvalidDataException or InvalidOperationException or AuthenticationException or
            NetworkInformationException or ArgumentException or NotSupportedException){ }
        finally{
            if(id!=0)meter!.End(id);
            flight?.Dispose();exchange?.End();
            grant.End(flow);
        }
    }
}
