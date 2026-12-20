using System.Buffers;
using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;

namespace DshProxy.Runtime;

internal enum ReadApi { Version, Groups, Rules, Connections, PacHeader }
internal sealed class IdentityException:Exception;
internal sealed class LoginNeeded:Exception;
internal readonly record struct ProcessKey(int Pid,long Born)
{
    internal static ProcessKey Pin(int pid,bool pac,ProcessKey? cached)
    {
        if(pid<=0)throw new IdentityException();
        using var proc=Process.GetProcessById(pid);
        var key=new ProcessKey(pid,proc.StartTime.ToUniversalTime().Ticks);
        if(cached==key && !proc.HasExited)return key;
        if(!proc.ProcessName.Equals(pac?"pythonw":"mihomo",StringComparison.OrdinalIgnoreCase))
            throw new IdentityException();
        var file=proc.MainModule?.FileName;
        if(string.IsNullOrEmpty(file)||!Path.IsPathFullyQualified(file)||file.StartsWith(@"\\",StringComparison.Ordinal)
            ||new DriveInfo(Path.GetPathRoot(file)!).DriveType!=DriveType.Fixed)throw new IdentityException();
        using var stream=new FileStream(file,FileMode.Open,FileAccess.Read,FileShare.Read|FileShare.Delete);
        if(stream.Length>128*1024*1024)throw new IdentityException();
        string pin=pac?"3049E7FC9A04855A98987392E23123F29B2E1A6A5B7A64CBB458DF844DD385BA":
            "4316FF91FECEC2FCA9ACB5612D7400BA228C069FFD325B1F17F46F1D4EF7E0CD";
        if(Convert.ToHexString(SHA256.HashData(stream))!=pin ||proc.HasExited)throw new IdentityException();
        return key;
    }
    internal void Check(){
        using var p=Process.GetProcessById(Pid);
        if(p.HasExited||p.StartTime.ToUniversalTime().Ticks!=Born)throw new IdentityException();
    }
}
internal readonly record struct TcpOwner(int State,uint Local,int Port,uint Remote,int Peer,int Pid)
{
    internal const uint Localhost=0x0100007f;
    [DllImport("iphlpapi.dll")]
    static extern uint GetExtendedTcpTable(byte[]? data,ref int size,bool order,int family,int kind,uint reserved);
    static int PortAt(ReadOnlySpan<byte> row,int offset)=>BinaryPrimitives.ReadUInt16BigEndian(row.Slice(offset,2));
    internal static TcpOwner[] Table(bool peers=false,int? sessionPort=null)
    {
        int size=0, kind=peers?5:3;
        if(GetExtendedTcpTable(null,ref size,false,2,kind,0)!=122)throw new IdentityException();
        for(int pass=0;pass<3 && size is >=4 and <= 16_777_216;pass++){
            int cap=size+4096;
            var buf=ArrayPool<byte>.Shared.Rent(cap);
            try{
                size=cap;
                uint status=GetExtendedTcpTable(buf,ref size,false,2,kind,0);
                if(status==122)continue;
                int count=BitConverter.ToInt32(buf,0);
                if(status!=0||count<0||count>(size-4)/24)throw new IdentityException();
                List<TcpOwner> rows=[];
                for(int i=0;i<count;i++){
                    var r=buf.AsSpan(4+i*24,24);
                    int port=PortAt(r,8);
                    if(sessionPort!=null?port!=sessionPort:port is not (9090 or 18080 or 8896 or 10809))continue;
                    rows.Add(new(BitConverter.ToInt32(r),BitConverter.ToUInt32(r[4..]),port,
                        BitConverter.ToUInt32(r[12..]),PortAt(r,16),BitConverter.ToInt32(r[20..])));
                }
                return rows.ToArray();
            }finally{ArrayPool<byte>.Shared.Return(buf,true);}
        }
        throw new IdentityException();
    }
    internal static int Listener(TcpOwner[] table,int port)
    {
        var items=table.Where(t=>t.State==2 && t.Port==port).ToArray();
        if(items.Length!=1||!(items[0].Local==Localhost||items[0].Local==0 && port is 18080 or 10809))return -1;
        return items[0].Pid;
    }
    internal static bool PeerOwned(TcpOwner[] table,int port,int client,int pid)
    {
        var rows=table.Where(t=>t.State==5 && t.Port==port && t.Local==Localhost &&
                      t.Remote==Localhost && t.Peer==client).ToArray();
        return rows.Length==1 && rows[0].Pid==pid;
    }
}

internal sealed class LocalTransport:IDisposable
{
    readonly HttpClient http;
    readonly bool pac;
    readonly int port;
    readonly ProcessKey owner;
    public LocalTransport(ProcessKey id,bool isPac=false){
        owner=id;pac=isPac;port=pac?18080:9090;
        http=new(new SocketsHttpHandler{
            UseProxy=false,AllowAutoRedirect=false,UseCookies=false,Credentials=null,PreAuthenticate=false,
            MaxResponseHeadersLength=12,MaxConnectionsPerServer=1,MaxResponseDrainSize=0,
            PooledConnectionLifetime=TimeSpan.FromMinutes(2),ConnectTimeout=TimeSpan.FromMilliseconds(900),
            ConnectCallback=Open
        }){Timeout=Timeout.InfiniteTimeSpan};
    }
    async ValueTask<Stream> Open(SocketsHttpConnectionContext context,CancellationToken ct)
    {
        if(context.DnsEndPoint.Host!="127.0.0.1" || context.DnsEndPoint.Port!=port)throw new IdentityException();
        var socket=new Socket(AddressFamily.InterNetwork,SocketType.Stream,ProtocolType.Tcp){NoDelay=true};
        try{
            await socket.ConnectAsync(new IPEndPoint(IPAddress.Loopback,port),ct).ConfigureAwait(false);
            var endpoint=(IPEndPoint)socket.LocalEndPoint!;
            if(!endpoint.Address.Equals(IPAddress.Loopback) || !TcpOwner.PeerOwned(TcpOwner.Table(true),port,endpoint.Port,owner.Pid))
                throw new IdentityException();
            owner.Check();
            return new NetworkStream(socket,true);
        }
        catch{socket.Dispose();throw;}
    }
    internal static Uri Endpoint(ReadApi api,bool pac)
    {
        if((api==ReadApi.PacHeader)!=pac)throw new InvalidOperationException();
        return new Uri(api switch{
            ReadApi.PacHeader=>"http://127.0.0.1:18080/proxy.pac",
            ReadApi.Version=>"http://127.0.0.1:9090/version",
            ReadApi.Connections=>"http://127.0.0.1:9090/connections",
            ReadApi.Groups=>"http://127.0.0.1:9090/group",
            ReadApi.Rules=>"http://127.0.0.1:9090/rules",
            _=>throw new InvalidOperationException()
        });
    }
    async Task<HttpResponseMessage> Get(ReadApi api,CancellationToken ct){
        owner.Check();
        using var request=new HttpRequestMessage(HttpMethod.Get,Endpoint(api,pac));
        var reply=await http.SendAsync(request,HttpCompletionOption.ResponseHeadersRead,ct).ConfigureAwait(false);
        if(reply.StatusCode==HttpStatusCode.OK)return reply;
        var status=reply.StatusCode;reply.Dispose();
        if(status is HttpStatusCode.Forbidden or HttpStatusCode.Unauthorized)throw new LoginNeeded();
        throw new InvalidDataException();
    }
    internal async Task<bool> PacAvailable(CancellationToken ct){
        using var response=await Get(ReadApi.PacHeader,ct).ConfigureAwait(false);
        owner.Check();
        return response.Content.Headers.ContentType?.MediaType=="application/x-ns-proxy-autoconfig"
            && response.Content.Headers.ContentLength is >0 and <=1_048_576;
    }
    internal async Task<T> Read<T>(ReadApi api,Func<JsonElement,T> project,CancellationToken ct){
        if(pac)throw new InvalidOperationException();
        using var response=await Get(api,ct).ConfigureAwait(false);
        int cap=api switch{ReadApi.Version=>4096,ReadApi.Connections=>4*1024*1024,_=>1024*1024};
        if(response.Content.Headers.ContentLength>cap || response.Content.Headers.ContentType?.MediaType!="application/json")
            throw new InvalidDataException();
        await using var stream=await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        var buffer=ArrayPool<byte>.Shared.Rent(Math.Min(cap,65536));
        int n=0;
        try{
            while(true){
                if(n>=cap)throw new InvalidDataException();
                if(n==buffer.Length){
                    var larger=ArrayPool<byte>.Shared.Rent(Math.Min(n*2,cap));
                    Buffer.BlockCopy(buffer,0,larger,0,n);
                    ArrayPool<byte>.Shared.Return(buffer,true);buffer=larger;
                }
                int read=await stream.ReadAsync(buffer.AsMemory(n,Math.Min(cap,buffer.Length)-n),ct).ConfigureAwait(false);
                if(read==0)break;
                n+=read;
            }
            owner.Check();
            using var doc=JsonDocument.Parse(buffer.AsMemory(0,n),new JsonDocumentOptions{MaxDepth=24,AllowDuplicateProperties=false});
            ct.ThrowIfCancellationRequested();
            return project(doc.RootElement);
        }
        finally{ ArrayPool<byte>.Shared.Return(buffer,true); }
    }
    public void Dispose()=>http.Dispose();
}
