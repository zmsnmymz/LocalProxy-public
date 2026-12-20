using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace DshProxy.Cli;

internal sealed partial class WinPac
{
    [DllImport(Dll,ExactSpelling=true,CharSet=CharSet.Unicode)]
    static extern nint WinHttpConnect(nint session,string host,ushort port,uint reserved);
    [DllImport(Dll,ExactSpelling=true,CharSet=CharSet.Unicode)]
    static extern nint WinHttpOpenRequest(nint connection,string verb,string path,nint version,nint referer,nint accepts,uint flags);
    [DllImport(Dll)]static extern bool WinHttpSetOption(nint h,uint option,ref uint data,int length);
    [DllImport(Dll)]static extern bool WinHttpSetOption(nint h,uint option,ref Info data,int length);
    [DllImport(Dll,SetLastError=true)]static extern bool WinHttpSetOption(nint h,uint option,ref Item data,int length);
    [DllImport(Dll,SetLastError=true)]static extern bool WinHttpSendRequest(nint h,nint headers,uint count,nint data,uint length,uint total,nuint context);
    [DllImport(Dll,SetLastError=true)]static extern bool WinHttpReceiveResponse(nint h,nint reserved);
    [DllImport(Dll)]static extern bool WinHttpQueryHeaders(nint h,uint level,nint name,out uint status,ref uint size,nint index);

    // Separate transport control. The URL used for classification is never
    // passed to Connect. Test only the selected WinHTTP token against an
    // owned HTTP origin and a non-forwarding 407/403 counter.
    internal static int SendLocal(PacFixture origin,PacFixture? counter,Answer selection,bool entry,string token){
        if(selection.Error!=0||selection.Routes.Length!=1||
           selection.Routes[0]!=(counter?.Address??"DIRECT"))throw new InvalidDataException();
        var session=Open(false);
        nint connection=0,request=0,address=0;
        try{
            connection=WinHttpConnect(session,"127.0.0.1",checked((ushort)origin.Port),0);
            if(connection==0)throw new InvalidOperationException();
            request=WinHttpOpenRequest(connection,"GET","/proof/"+token,0,0,0,0);
            uint disable=15,high=2;
            if(request==0||!WinHttpSetOption(request,63,ref disable,4)||!WinHttpSetOption(request,77,ref high,4))
                throw new InvalidOperationException();
            if(counter!=null){
                if(entry){
                    address=Marshal.StringToHGlobalUni("127.0.0.1");
                    var item=new Item{Proxy=1,Scheme=1,Server=address,Port=(ushort)counter.Port};
                    if(!WinHttpSetOption(request,39,ref item,Marshal.SizeOf<Item>()))return -Marshal.GetLastPInvokeError();
                }else{
                    address=Marshal.StringToHGlobalUni(counter.Address);
                    var route=new Info{Access=3,Proxy=address};
                    if(!WinHttpSetOption(request,38,ref route,Marshal.SizeOf<Info>()))throw new InvalidOperationException();
                }
            }
            if(!WinHttpSendRequest(request,0,0,0,0,0,0)||!WinHttpReceiveResponse(request,0))
                return -Marshal.GetLastPInvokeError();
            uint size=4;
            if(!WinHttpQueryHeaders(request,0x20000013,0,out uint status,ref size,0))throw new InvalidOperationException();
            return checked((int)status);
        }finally{
            if(request!=0)WinHttpCloseHandle(request);
            if(connection!=0)WinHttpCloseHandle(connection);
            WinHttpCloseHandle(session);
            Marshal.FreeHGlobal(address);
        }
    }

    // Independent .NET transport control. DNS is never called. Even a client
    // that tries a fallback can only reach the counter for this run.
    internal static async Task<int> ManagedLocal(PacFixture origin,PacFixture? counter,Answer selection,
        bool tunnel,string token,CancellationToken ct){
        var name=token+".proof.invalid";
        if(selection.Error!=0||selection.Routes.Length!=1||
           selection.Routes[0]!=(counter?.Address??"DIRECT")||tunnel&&counter==null)throw new InvalidDataException();
        using var transport=new SocketsHttpHandler{
            UseCookies=false,AllowAutoRedirect=false,Credentials=null,PreAuthenticate=false,
            UseProxy=counter!=null,Proxy=counter==null?null:new WebProxy("http://"+counter.Address,false),
            ConnectCallback=async (context,token)=>{
                var ep=context.DnsEndPoint;
                if(!((ep.Host==name&&ep.Port==origin.Port)||
                    (counter!=null&&ep.Host=="127.0.0.1"&&ep.Port==counter.Port)))throw new InvalidOperationException();
                var socket=new Socket(AddressFamily.InterNetwork,SocketType.Stream,ProtocolType.Tcp);
                try{
                    await socket.ConnectAsync(IPAddress.Loopback,ep.Port,token);
                    return new NetworkStream(socket,true);
                }catch{socket.Dispose();throw;}
            }
        };
        using var client=new HttpClient(transport){Timeout=TimeSpan.FromSeconds(3)};
        try{
            using var reply=await client.GetAsync((tunnel?"https":"http")+"://"+name+":"+origin.Port+"/proof/"+token,
                HttpCompletionOption.ResponseHeadersRead,ct);
            return (int)reply.StatusCode;
        }catch(HttpRequestException e)when(tunnel&&e.HttpRequestError==HttpRequestError.ProxyTunnelError){
            return (int?)e.StatusCode??0;
        }
    }
}
