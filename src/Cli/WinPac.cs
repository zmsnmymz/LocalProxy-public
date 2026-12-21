using System.Collections.Concurrent;
using System.IO;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace DshProxy.Cli;

// Dedicated handles, no automatic discovery, no IE settings and no automatic logon.
// Resolution passes only a URL to the PAC interpreter. It sends no target request.
[SupportedOSPlatform("windows")]
internal sealed partial class WinPac : IDisposable
{
    [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)]
    struct Options {
        public uint Flags,Detect;
        public string Url;
        public nint Reserved;
        public uint Reserved2,AutoLogon;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct Result { public uint Count; public nint Entries; }
    [StructLayout(LayoutKind.Sequential)]
    struct Item { public int Proxy,Bypass,Scheme; public nint Server; public ushort Port; }
    [StructLayout(LayoutKind.Sequential)]
    struct Info { public uint Access; public nint Proxy,Bypass; }
    const uint Done=0x01000000,Failed=0x00200000;
    delegate void Callback(nint handle,nuint context,uint status,nint data,uint length);
    const string Dll="winhttp.dll";
    [DllImport(Dll,ExactSpelling=true,CharSet=CharSet.Unicode,SetLastError=true)]
    static extern nint WinHttpOpen(string agent,uint access,nint server,nint bypass,uint flags);
    [DllImport(Dll)]static extern bool WinHttpSetTimeouts(nint h,int resolve,int connect,int send,int receive);
    [DllImport(Dll)]static extern bool WinHttpCloseHandle(nint handle);
    [DllImport(Dll)]static extern uint WinHttpCreateProxyResolver(nint h,out nint resolver);
    [DllImport(Dll)]static extern nint WinHttpSetStatusCallback(nint h,Callback handler,uint mask,nuint reserved);
    [DllImport(Dll,ExactSpelling=true,CharSet=CharSet.Unicode)]
    static extern uint WinHttpGetProxyForUrlEx(nint resolver,string target,ref Options opts,nuint context);
    [DllImport(Dll)]static extern uint WinHttpGetProxyResult(nint resolver,out Result result);
    [DllImport(Dll)]static extern void WinHttpFreeProxyResult(ref Result result);
    [DllImport(Dll,ExactSpelling=true,CharSet=CharSet.Unicode,SetLastError=true)]
    static extern bool WinHttpGetProxyForUrl(nint session,string target,ref Options opts,out Info info);
    [DllImport("kernel32.dll")]static extern nint GlobalFree(nint memory);
    static readonly ConcurrentDictionary<nuint,TaskCompletionSource<uint>> Waiting=new();
    static long next;
    // The callback can arrive after timeout. Context is just a unique number.
    static readonly Callback Complete=(_,key,status,data,length)=>{
        if(!Waiting.TryGetValue(key,out var signal))return;
        if(status==Done)signal.TrySetResult(0);
        if(status==Failed)signal.TrySetResult(data!=0&&length>=IntPtr.Size+4?
            (uint)Marshal.ReadInt32(data,IntPtr.Size):1);
    };
    static nint Open(bool async){
        nint h=WinHttpOpen("LocalProxy-Offline/1",1,0,0,async?0x10000000u:0);
        if(h==0)throw new InvalidOperationException();
        if(WinHttpSetTimeouts(h,1200,1200,1500,1500))return h;
        WinHttpCloseHandle(h);throw new InvalidOperationException();
    }
    readonly string resultHost="127.0.0.1";
    readonly nint session,legacy;
    internal WinPac(){
        session=Open(true);
        try{legacy=Open(false);}catch{WinHttpCloseHandle(session);throw;}
    }
    static Options Configure(string pac,bool fresh){
        if(!Uri.TryCreate(pac,UriKind.Absolute,out var uri)||uri.Scheme!="http"||uri.Host!="127.0.0.1"||
            uri.Port<20000||uri.UserInfo.Length!=0||uri.AbsoluteUri!=pac)throw new InvalidDataException();
        // WINHTTP_AUTOPROXY_CONFIG_URL, optionally NO_CACHE_CLIENT/SVC.
        return new(){Url=pac,Flags=2u|(fresh?0x180000u:0)};
    }
    internal sealed record Answer(string[] Routes,uint Error=0);
    static Answer Error(uint code)=>new([],code);
    internal Answer Legacy(string pac,string url,bool fresh=true){
        var opts=Configure(pac,fresh);
        if(!WinHttpGetProxyForUrl(legacy,url,ref opts,out var item))return Error((uint)Marshal.GetLastPInvokeError());
        try{
            if(item.Bypass!=0&&!string.IsNullOrEmpty(Marshal.PtrToStringUni(item.Bypass)))return Error(1);
            if(item.Access==1)return new(["DIRECT"]);
            if(item.Access!=3||item.Proxy==0)return Error(1);
            return new([Marshal.PtrToStringUni(item.Proxy)!]);
        }finally{
            if(item.Proxy!=0)GlobalFree(item.Proxy);
            if(item.Bypass!=0)GlobalFree(item.Bypass);
        }
    }
    internal async Task<Answer> Resolve(string pac,string url,CancellationToken ct,bool fresh=true){
        var opts=Configure(pac,fresh);
        uint err=WinHttpCreateProxyResolver(session,out var resolver);
        if(err!=0)return Error(err);
        var key=(nuint)Interlocked.Increment(ref next);
        try{
            if(WinHttpSetStatusCallback(resolver,Complete,Done|Failed,0)==-1)return Error(1);
            var wait=new TaskCompletionSource<uint>(TaskCreationOptions.RunContinuationsAsynchronously);
            if(!Waiting.TryAdd(key,wait))throw new InvalidOperationException();
            err=WinHttpGetProxyForUrlEx(resolver,url,ref opts,key);
            if(err==997)err=await wait.Task.WaitAsync(TimeSpan.FromSeconds(4),ct);
            if(err!=0)return Error(err);
            err=WinHttpGetProxyResult(resolver,out var result);
            if(err!=0)return Error(err);
            try{
                if(result.Count is 0 or >4||result.Entries==0)return Error(1);
                var routes=new string[result.Count];
                for(int i=0;i<result.Count;i++){
                    var item=Marshal.PtrToStructure<Item>(result.Entries+i*Marshal.SizeOf<Item>());
                    if(item.Proxy==0)routes[i]="DIRECT";
                    else if(item.Scheme==1&&Marshal.PtrToStringUni(item.Server)==resultHost)
                        routes[i]=resultHost+":"+item.Port;
                    else return Error(1);
                }
                return new(routes);
            }finally{WinHttpFreeProxyResult(ref result);}
        }finally{Waiting.TryRemove(key,out _);WinHttpCloseHandle(resolver);}
    }
    public void Dispose(){WinHttpCloseHandle(legacy);WinHttpCloseHandle(session);}
}
