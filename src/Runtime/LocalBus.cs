using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Win32.SafeHandles;

namespace DshProxy.Runtime;

public sealed record Request(string Method, string RequestId, int? Version=null, string? Action=null,
    string? Group=null,string? Node=null,string? Domain=null,string? Kind=null,string? Plan=null,
    string? Operation=null,int? Revision=null,string? Batch=null,int Protocol=1,string? Other=null,
    string? Family=null,string? Sample=null,string? Path=null)
{
    public static readonly JsonSerializerOptions Format=new(JsonSerializerDefaults.Web) {
        AllowDuplicateProperties=false, UnmappedMemberHandling=JsonUnmappedMemberHandling.Disallow,
        PropertyNameCaseInsensitive=false, RespectNullableAnnotations=true, MaxDepth=8,
        NumberHandling=JsonNumberHandling.Strict
    };
    public static string Json(object value)=>JsonSerializer.Serialize(value,Format);
    public static string Id()=>Guid.NewGuid().ToString("N");
    public static bool IsId(string? value)=>value!=null&&value.Length is >0 and <=48&&value.All(c=>char.IsAsciiLetterOrDigit(c)||c is '-' or '_');
    public static string Reply(Request q,string code,object? data=null,string? instance=null,int version=0,int generation=0,string evidence="local",bool ok=true)
        => Json(new{protocol=1,product="1.0.0",requestId=IsId(q.RequestId)?q.RequestId:null,instance,version,generation,
            observedAt=DateTimeOffset.UtcNow,evidence,ok,code,data});
    public static string Fail(Request q,string code)=>Reply(q,code,ok:false);
}
public sealed record Caller(string Channel,int Pid,long Started);

[SupportedOSPlatform("windows")]
public static class LocalBus
{
    [DllImport("kernel32.dll")] static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe,out int pid);
    [DllImport("kernel32.dll")] static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe,out int pid);
    static readonly UTF8Encoding Utf=new(false,true);
    static readonly int DesktopSession=Process.GetCurrentProcess().SessionId;
    const PipeOptions Options=PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly;
    internal static string Installed=>Path.GetDirectoryName(typeof(LocalBus).Assembly.Location)??throw new UnauthorizedAccessException();
    static string Name(bool lab){
        using var user=WindowsIdentity.GetCurrent();
        string key=user.User!.Value+"/"+DesktopSession+(lab?"/v100-test/"+Installed.ToUpperInvariant() :"/v100-personal");
        return "DshProxy.V2.1."+Convert.ToHexString(SHA256.HashData(Utf.GetBytes(key)))[..28];
    }
    [StructLayout(LayoutKind.Sequential)]
    readonly record struct FileIdentity(ulong Volume,ulong Low,ulong High);
    [DllImport("kernel32.dll",ExactSpelling=true)]
    static extern bool GetFileInformationByHandleEx(SafeFileHandle file,int kind,out FileIdentity info,uint bytes);
    static FileIdentity Identity(SafeFileHandle handle){
        const int FileIdInfo=18;
        if(!GetFileInformationByHandleEx(handle,FileIdInfo,out var id,(uint)Marshal.SizeOf<FileIdentity>())||
           (id.Low==0&&id.High==0))throw new UnauthorizedAccessException();
        return id;
    }
    static Caller Identify(int pid,bool server){
        using var p=Process.GetProcessById(pid);
        var exe=p.MainModule?.FileName??"";
        if(p.HasExited||p.SessionId!=DesktopSession)throw new UnauthorizedAccessException();
        var born=p.StartTime.ToFileTimeUtc();
        var leaf=Path.GetFileName(exe);
        bool Is(string expected)=>leaf.All(char.IsAscii)&&leaf.Equals(expected,StringComparison.OrdinalIgnoreCase);
        var expected=server?(Is("DshProxy.exe")?"DshProxy.exe":null):
            Is("DshProxy.Cli.exe")?"DshProxy.Cli.exe":Is("DshProxy.Mcp.exe")?"DshProxy.Mcp.exe":null;
        if(expected==null||!string.Equals(Path.GetDirectoryName(exe),Installed,StringComparison.OrdinalIgnoreCase)){
            if(server)throw new UnauthorizedAccessException();
            // Uninstalled callers only get the authenticated application route.
            return new("application",pid,born);
        }
        // A launcher can change case. This must still name the same installed
        // file, including on a volume with case-sensitive directories.
        var canonical=Path.Combine(Installed,expected);
        if((File.GetAttributes(exe)|File.GetAttributes(canonical)).HasFlag(FileAttributes.ReparsePoint))
            throw new UnauthorizedAccessException();
        using var image=File.OpenHandle(exe,FileMode.Open,FileAccess.Read,FileShare.Read);
        using var installed=File.OpenHandle(canonical,FileMode.Open,FileAccess.Read,FileShare.Read);
        if(Identity(image)!=Identity(installed)||p.HasExited)throw new UnauthorizedAccessException();
        return new(server?"desktop":expected=="DshProxy.Cli.exe"?"cli":"mcp",pid,born);
    }
    static async Task Write(Stream stream,string value,CancellationToken ct){
        var b=Utf.GetBytes(value);
        if(b.Length>65536)throw new InvalidDataException();
        await stream.WriteAsync(BitConverter.GetBytes(b.Length),ct);
        await stream.WriteAsync(b,ct);
    }
    static async Task<string> Read(Stream stream,int max,CancellationToken ct){
        var size=new byte[4];await stream.ReadExactlyAsync(size,ct);
        int n=BitConverter.ToInt32(size);
        if(n<2||n>max)throw new InvalidDataException();
        var b=new byte[n];await stream.ReadExactlyAsync(b,ct);
        return Utf.GetString(b);
    }
    public static Task<string> Call(Request q,bool lab)=>Call(q,lab,null);
    // The participating HTTPS client binds its socket to the authenticated desktop,
    // never to a PID or executable path supplied on the command line.
    public static async Task<string> Call(Request q,bool lab,Action<Caller>? verifiedPeer){
        using var pipe=new NamedPipeClientStream(".",Name(lab),PipeDirection.InOut,Options,TokenImpersonationLevel.Identification);
        using var time=new CancellationTokenSource(q.Method=="probe"?72000:35000);
        try{
            await pipe.ConnectAsync(850,time.Token);
            if(!GetNamedPipeServerProcessId(pipe.SafePipeHandle,out int pid))throw new UnauthorizedAccessException();
            var peer=Identify(pid,true);
            await Write(pipe,Request.Json(q),time.Token);
            var json=await Read(pipe,65536,time.Token);
            using var doc=JsonDocument.Parse(json);
            if(doc.RootElement.GetProperty("protocol").GetInt32()!=1||doc.RootElement.GetProperty("requestId").GetString()!=q.RequestId||peer!=Identify(pid,true))
                throw new UnauthorizedAccessException();
            verifiedPeer?.Invoke(peer);
            return json;
        }catch(TimeoutException){return Request.Fail(q,"not_running");}
        catch(UnauthorizedAccessException){return Request.Fail(q,"identity_denied");}
        catch{return Request.Fail(q,"result_unknown");}
    }
    public static async Task Listen(bool lab,Func<Request,Caller,Task<string>> dispatch,CancellationToken ct){
        var pending=new List<Task>();
        try{
            while(!ct.IsCancellationRequested){
                pending.RemoveAll(t=>t.IsCompleted);
                if(pending.Count>=7){await Task.WhenAny(pending);continue;}
                var pipe=new NamedPipeServerStream(Name(lab),PipeDirection.InOut,8,PipeTransmissionMode.Byte,Options,4096,4096);
                try{await pipe.WaitForConnectionAsync(ct);}
                catch{pipe.Dispose();throw;}
                pending.Add(Serve(pipe));
            }
        }catch(OperationCanceledException)when(ct.IsCancellationRequested){}
        finally{await Task.WhenAll(pending);}
        async Task Serve(NamedPipeServerStream pipe){
            using(pipe)using(var deadline=CancellationTokenSource.CreateLinkedTokenSource(ct)){
                try{
                    deadline.CancelAfter(2800);
                    if(!GetNamedPipeClientProcessId(pipe.SafePipeHandle,out int pid))return;
                    var caller=Identify(pid,false);
                    var q=JsonSerializer.Deserialize<Request>(await Read(pipe,8192,deadline.Token),Request.Format);
                    if(q==null||q.Method==null||q.Protocol!=1||!Request.IsId(q.RequestId)||caller!=Identify(pid,false))return;
                    if((caller.Channel=="application")!=(q.Method=="application_route"))return;
                    // Once accepted the desktop finishes independently of the life of the requesting process.
                    deadline.CancelAfter(Timeout.Infinite);
                    var result=await dispatch(q,caller);
                    deadline.CancelAfter(2200);
                    await Write(pipe,result,deadline.Token);
                }catch{ /* A disconnected or malformed client cannot tear down the listener. */ }
            }
        }
    }
}
