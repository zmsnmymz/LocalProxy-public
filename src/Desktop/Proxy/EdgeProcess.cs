using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;
using static DshProxy.Desktop.Proxy.Wire;

namespace DshProxy.Desktop.Proxy;

// The one desktop action owns a new, unnamed, non-inheritable job. No command
// line, window, cookie or profile from an existing browser is used.
internal sealed partial class KernelJob
{
    [DllImport("kernel32")]static extern bool IsProcessInJob(SafeProcessHandle process,nint job,out bool member);
    [DllImport("kernel32")]static extern SafeProcessHandle OpenProcess(uint access,bool inherit,int pid);
    [DllImport("kernel32")]static extern bool GetProcessTimes(SafeProcessHandle h,out long start,out long exit,out long kernel,out long user);
    [DllImport("kernel32")]static extern uint WaitForSingleObject(SafeProcessHandle h,uint milliseconds);
    [DllImport("kernel32")]static extern bool TerminateJobObject(nint job,uint status);
    [DllImport("kernel32")]static extern bool QueryInformationJobObject(nint job,int kind,byte[] buffer,int size,out int result);
    [DllImport("ntdll")]static extern int NtQueryInformationProcess(SafeProcessHandle h,int kind,nint buf,int length,out int size);
    internal Process OpenWindow(string exe,string dir,int port){
        Require(port is >=20000 and <=65535&&Owner(port)==Environment.ProcessId&&!dir.Contains('"'));
        // No PAC, debugger, extension, proxy credentials, TLS exceptions or caller-provided arguments.
        var cmd=new StringBuilder($"\"{exe}\" --user-data-dir=\"{dir}\" --inprivate --new-window "+
            "--no-first-run --no-default-browser-check --no-service-autorun --disable-background-mode "+
            "--disable-background-networking --disable-sync --disable-extensions --disable-quic "+
            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp "+
            "\"--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1\" "+
            $"--proxy-server=http://127.0.0.1:{port} \"--proxy-bypass-list=<-loopback>\" http://127.0.0.1:{port}/");
        var si=new StartInfo{Size=Marshal.SizeOf<StartInfo>()-IntPtr.Size};
        var env=Marshal.StringToHGlobalUni(string.Join('\0',new[]{"APPDATA","HOME","LOCALAPPDATA","SystemDrive","SystemRoot","TEMP","TMP","USERPROFILE","WINDIR"}
            .Select(k=>k+"="+(k is "SystemDrive" or "SystemRoot" or "WINDIR"?Environment.GetEnvironmentVariable(k):dir)))+"\0\0");
        try{
            Require(CreateProcessW(exe,cmd,0,0,false,0x404,env,dir,ref si,out var c));
            Process? root=null;
            try{
                Require(AssignProcessToJobObject(handle,c.Process));
                int chars=32768;var name=new StringBuilder(chars);
                Require(QueryFullProcessImageNameW(c.Process,0,name,ref chars)&&name.ToString().Equals(exe,StringComparison.OrdinalIgnoreCase));
                root=Process.GetProcessById(c.Pid);_=root.Handle;_=root.StartTime;
                Require(ResumeThread(c.Thread)!=uint.MaxValue);
                return root;
            }catch{TerminateProcess(c.Process,2);root?.Dispose();throw;}
            finally{CloseHandle(c.Thread);CloseHandle(c.Process);}
        }finally{Marshal.FreeHGlobal(env);}
    }
    internal static bool Running(SafeProcessHandle h){
        Require(!h.IsInvalid&&!h.IsClosed);
        return WaitForSingleObject(h,0) switch{0=>false,258=>true,_=>throw new InvalidDataException()};
    }
    // Query flags only after verifying this job, the signed build path, direct
    // parent and lifetime. The role is an additional constraint, never evidence by itself.
    internal sealed class WrongRole:InvalidOperationException;
    internal SafeProcessHandle CheckService(int id,Process root,string exe){
        var h=OpenProcess(0x101000,false,id);
        try{
            Require(handle!=0&&Running(h)&&IsProcessInJob(h,handle,out bool ours)&&ours&&
                !root.HasExited&&id!=root.Id&&GetProcessTimes(h,out long born,out _,out _,out _)&&born>=root.StartTime.ToFileTimeUtc());
            int chars=32768;var name=new StringBuilder(chars);
            Require(QueryFullProcessImageNameW(h.DangerousGetHandle(),0,name,ref chars)&&name.ToString().Equals(exe,StringComparison.OrdinalIgnoreCase));
            const int size=65552;
            var buf=Marshal.AllocHGlobal(size);
            try{
                Require(NtQueryInformationProcess(h,0,buf,48,out _)==0&&Marshal.ReadIntPtr(buf,40)==root.Id);
                Require(NtQueryInformationProcess(h,60,buf,size,out int bytes)==0&&bytes is >=16 and <=size);
                int n=(ushort)Marshal.ReadInt16(buf);
                var start=Marshal.ReadIntPtr(buf,8);
                Require(n>0&&n%2==0&&start>=buf+16&&start<=buf+bytes-n);
                var args=Marshal.PtrToStringUni(start,n/2).Split(' ',StringSplitOptions.RemoveEmptyEntries);
                if(!DshProxy.Core.EdgeConnect.NetworkRole(args))throw new WrongRole();
            }finally{Marshal.FreeHGlobal(buf);}
            Require(Running(h)&&!root.HasExited);
            return h;
        }catch{h.Dispose();throw;}
    }
    internal async Task<bool> DrainWindow(){
        if(handle==0)return false;
        TerminateJobObject(handle,0);
        var data=new byte[48];
        for(int i=0;i<60;i++){
            if(!QueryInformationJobObject(handle,1,data,data.Length,out _))return false;
            if(BitConverter.ToUInt32(data,40)==0)return true;
            await Task.Delay(50).ConfigureAwait(false);
        }
        return false;
    }
}

internal sealed class EdgeProcess
{
    internal const string Version="159.0.4402.55";
    const string ExeHash="16A60FD58DC3AF1437ACD28130F0B14E5BDEFFB270AB2BEBF2BE5B40CDF7FF43";
    const string LibraryHash="3D6AFD3CF1F3ACA01482162A7BCA5BB1ABB258F7163264FC6F3ED4EB10695186";
    static string BrowserRoot=>Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),"Microsoft","Edge","Application");
    static string Exe=>Path.Combine(BrowserRoot,"msedge.exe");
    readonly KernelJob job=new();
    readonly object sync=new();
    SafeProcessHandle? network;
    int pid;
    Process? root;
    string? home;
    internal bool Running=>root is {HasExited:false};
    internal bool Removed{get;private set;}
    [DllImport("kernel32",CharSet=CharSet.Unicode)]static extern bool CreateDirectoryW(string dir,nint security);
    static FileStream Pin(string path,string hash){
        var file=File.OpenRead(EngineFile.Local(path));
        try{
            Require(Convert.ToHexString(SHA256.HashData(file))==hash);
            return file;
        }catch{file.Dispose();throw;}
    }
    internal static void OnExit(Process owned,Action<bool> exited){
        owned.Exited+=(_,_)=>{
            bool failed;
            try{failed=owned.ExitCode!=0;}catch{failed=true;}
            exited(failed);
        };
        owned.EnableRaisingEvents=true;
    }
    internal void Start(int port,Action<bool> exited){
        using var image=Pin(Exe,ExeHash);
        using var dll=Pin(Path.Combine(BrowserRoot,Version,"msedge.dll"),LibraryHash);
        var dir=EngineFile.Local(Path.Combine(AppContext.BaseDirectory,".edge-"+Guid.NewGuid().ToString("N")));
        Require(CreateDirectoryW(dir,0));
        home=dir;
        root=job.OpenWindow(Exe,dir,port);
        OnExit(root,exited);
        Require(!root.HasExited);
    }
    internal bool Network(int id,out bool fresh){
        lock(sync){
            fresh=false;
            if(id<=0||!Running)return false;
            if(network!=null&&KernelJob.Running(network))return id==pid;
            var next=job.CheckService(id,root!,Exe);
            network?.Dispose();network=next;pid=id;fresh=true;
            return true;
        }
    }
    internal async Task<bool> Close(){
        bool done=false;
        try{done=await job.DrainWindow().ConfigureAwait(false);}
        finally{
            lock(sync){job.Dispose();network?.Dispose();root?.Dispose();root=null;}
        }
        if(home==null){Removed=true;return done;}
        if(!done)return false;
        for(int i=0;i<8;i++){
            try{
                string path=EngineFile.Local(home);
                Require(Path.GetDirectoryName(path)==Path.TrimEndingDirectorySeparator(AppContext.BaseDirectory)&&
                    Path.GetFileName(path).StartsWith(".edge-",StringComparison.Ordinal));
                if(Directory.Exists(path))Directory.Delete(path,true);
                Removed=!Directory.Exists(path);
                break;
            }catch(IOException){}catch(UnauthorizedAccessException){}
            await Task.Delay(90).ConfigureAwait(false);
        }
        return done;
    }
}
