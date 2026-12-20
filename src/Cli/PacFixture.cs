using System.Net;
using System.IO;
using System.Net.Sockets;
using System.Text;
using System.Security.Cryptography;

namespace DshProxy.Cli;

// One read-only PAC slot or one terminal counter. No socket to an upstream,
// no CONNECT implementation, no supplied file/target, no authentication.
internal sealed class PacFixture : IAsyncDisposable
{
    internal enum Kind { Script,Origin,Challenge,Deny }
    readonly TcpListener server=new(IPAddress.Loopback,0);
    readonly CancellationTokenSource end=new(TimeSpan.FromSeconds(90));
    readonly Kind role;
    readonly Task accept;
    readonly string key=Guid.NewGuid().ToString("N");
    internal string Label=>key[..12];
    internal volatile string? Last;
    volatile string? body;
    int revision=1;
    int hits,misses,connections;
    internal int Connections=>Volatile.Read(ref connections);
    internal int Hits=>Volatile.Read(ref hits);
    internal int Missing=>Volatile.Read(ref misses);
    internal int Port{get;}
    internal string Address=>"127.0.0.1:"+Port;
    internal string Script=>"http://"+Address+"/"+key+".pac?v="+revision;
    internal void Advance()=>revision++;
    internal string Hash=>Convert.ToHexString(SHA256.HashData(Encoding.ASCII.GetBytes(body??"")));
    internal bool Stopped{get;private set;}
    internal PacFixture(Kind kind){
        role=kind;
        server.Server.ExclusiveAddressUse=true;
        server.Start(8);
        Port=((IPEndPoint)server.LocalEndpoint).Port;
        if(Port<20000){server.Stop();throw new InvalidOperationException();}
        accept=Listen();
    }
    internal void Publish(string? script){
        if(role!=Kind.Script)throw new InvalidOperationException();
        if(script!=null&&(script.Length is 0 or >256000||script.Any(c=>!char.IsAscii(c))||
            new[]{"dnsResolve","isResolvable","isInNet","myIpAddress","http:","https:","@","Authorization","password"}
                .Any(word=>script.Contains(word,StringComparison.OrdinalIgnoreCase))))throw new InvalidDataException();
        body=script;
    }
    async Task Listen(){
        try{
            while(!end.IsCancellationRequested){
                using var client=await server.AcceptTcpClientAsync(end.Token);
                Interlocked.Increment(ref connections);
                try{
                    using var timer=CancellationTokenSource.CreateLinkedTokenSource(end.Token);
                    timer.CancelAfter(1500);
                    var ct=timer.Token;
                    var stream=client.GetStream();
                    byte[] bytes=new byte[8192];
                    int size=0;
                    do{
                        int n=await stream.ReadAsync(bytes.AsMemory(size),ct);
                        if(n==0)throw new EndOfStreamException();
                        size+=n;
                    }while(size<bytes.Length&&bytes.AsSpan(0,size).IndexOf("\r\n\r\n"u8)<0);
                    int line=bytes.AsSpan(0,size).IndexOf("\r\n"u8);
                    if(line<0||line>512||bytes.AsSpan(0,size).IndexOf("\r\n\r\n"u8)<0)continue;
                    var request=Encoding.ASCII.GetString(bytes,0,line);
                    Array.Clear(bytes);
                    var file=body;
                    string status,extra="",text="";
                    if(role==Kind.Script){
                        if(!request.StartsWith("GET /"+key+".pac?v=",StringComparison.Ordinal))continue;
                        if(file==null){
                            Interlocked.Increment(ref misses);
                            status="410 Gone";
                        }else{
                            Interlocked.Increment(ref hits);
                            status="200 OK";text=file;
                            extra="Content-Type: application/x-ns-proxy-autoconfig\r\n";
                        }
                    }else{
                        // Correlate the individual request with its actual receiving
                        // listener. Never return a raw request line or headers.
                        var fields=request.Split(' ');
                        if(fields.Length!=3)continue;
                        string token;
                        if(fields[0]=="CONNECT"&&fields[1].Contains(".proof.invalid:",StringComparison.Ordinal))
                            token=fields[1].Split('.')[0];
                        else if(fields[0]=="GET"&&fields[1].Contains("/proof/",StringComparison.Ordinal))
                            token=fields[1].Split('/')[^1];
                        else continue;
                        if(!Guid.TryParseExact(token,"N",out _))continue;
                        Last=token;
                        Interlocked.Increment(ref hits);
                        status=role switch{Kind.Origin=>"204 No Content",Kind.Challenge=>"407 Proxy Authentication Required",_=>"403 Forbidden"};
                        extra="X-Lab-Receiver: "+Label+"\r\n";
                        if(role==Kind.Challenge)extra+="Proxy-Authenticate: Basic realm=\"offline\"\r\n";
                    }
                    var response=Encoding.ASCII.GetBytes($"HTTP/1.1 {status}\r\n{extra}Content-Length: {text.Length}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{text}");
                    await stream.WriteAsync(response,ct);
                }catch(Exception e)when(e is IOException or SocketException or OperationCanceledException){}
            }
        }catch(OperationCanceledException)when(end.IsCancellationRequested){}
    }
    public async ValueTask DisposeAsync(){
        end.Cancel();
        try{await accept;}finally{server.Stop();end.Dispose();}
        Stopped=true;
    }
}
