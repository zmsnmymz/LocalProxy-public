using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;
using DshProxy.Core;
using static DshProxy.Desktop.Proxy.Wire;

namespace DshProxy.Desktop.Proxy;

// Codes come from this assembly only. Never propagate exception messages, paths,
// command lines or process identifiers to UI, CLI or MCP.
internal sealed class EdgeStartFailure(string reason,int? native=null):Exception(reason)
{
    internal string Reason=>Message;
    internal int? Native=>native;
    internal static void Check(bool ok,string reason){
        if(!ok)throw new EdgeStartFailure(reason,Marshal.GetLastPInvokeError());
    }
}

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
        return StartOwned(exe,cmd,dir);
    }
    // StartInfo is STARTUPINFOEX. Without EXTENDED_STARTUPINFO_PRESENT,
    // cb ends immediately before lpAttributeList, including native padding.
    static int StartupSize=>Marshal.OffsetOf<StartInfo>(nameof(StartInfo.Attributes)).ToInt32();
    Process StartOwned(string exe,StringBuilder cmd,string dir,Action<Process>? observeSuspended=null){
        var si=new StartInfo{Size=StartupSize};
        var env=Marshal.StringToHGlobalUni(string.Join('\0',new[]{"APPDATA","HOME","LOCALAPPDATA","SystemDrive","SystemRoot","TEMP","TMP","USERPROFILE","WINDIR"}
            .Select(k=>k+"="+(k is "SystemDrive" or "SystemRoot" or "WINDIR"?Environment.GetEnvironmentVariable(k):dir)))+"\0\0");
        try{
            const uint createSuspended=4,unicode=0x400,noConsole=0x08000000;
            var flags=createSuspended|unicode|(observeSuspended==null?0:noConsole);
            EdgeStartFailure.Check(CreateProcessW(exe,cmd,0,0,false,flags,env,dir,ref si,out var c),"create_process");
            Process? root=null;
            try{
                EdgeStartFailure.Check(AssignProcessToJobObject(handle,c.Process),"assign_job");
                int chars=32768;var name=new StringBuilder(chars);
                EdgeStartFailure.Check(QueryFullProcessImageNameW(c.Process,0,name,ref chars),"query_image");
                if(!name.ToString().Equals(exe,StringComparison.OrdinalIgnoreCase))throw new EdgeStartFailure("image_mismatch");
                root=Process.GetProcessById(c.Pid);_=root.Handle;_=root.StartTime;
                observeSuspended?.Invoke(root);
                EdgeStartFailure.Check(ResumeThread(c.Thread)!=uint.MaxValue,"resume_process");
                return root;
            }catch{TerminateProcess(c.Process,2);root?.Dispose();throw;}
            finally{CloseHandle(c.Thread);CloseHandle(c.Process);}
        }finally{Marshal.FreeHGlobal(env);}
    }
    [StructLayout(LayoutKind.Sequential)]
    struct BasicInfo {
        public int ExitStatus;
        public nint Peb;
        public nuint Affinity;
        public int Priority;
        public nuint Id,Parent;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct UnicodeText {
        public ushort Length,Capacity;
        public nint Buffer;
    }
    // Exercise the exact non-extended launch path on an inert, pinned tool.
    // The test never constructs an EdgeProcess or a browser command.
    internal async Task ProbeNative(string dir,CancellationToken ct){
        Require(StartupSize==104&&Marshal.SizeOf<StartInfo>()==112&&Marshal.SizeOf<Child>()==24&&
            Marshal.SizeOf<BasicInfo>()==48&&Marshal.OffsetOf<BasicInfo>(nameof(BasicInfo.Parent))==40&&
            Marshal.SizeOf<UnicodeText>()==16&&Marshal.OffsetOf<UnicodeText>(nameof(UnicodeText.Buffer))==8);
        var exe=EngineFile.Local(Path.Combine(Environment.SystemDirectory,"curl.exe"));
        using var image=File.OpenRead(exe);
        Require(Convert.ToHexString(SHA256.HashData(image))=="3345339164CF384EFF527B6C3160FEA8D849A4231EC6CA80513E3A739E505168");
        // A file as the working directory must fail before resume. Check the
        // diagnostic without accessing any browser or logging exception text.
        try{
            using var unexpected=StartOwned(exe,new StringBuilder($"\"{exe}\" -q --version"),exe,_=>{});
            throw new InvalidDataException();
        }catch(EdgeStartFailure e)when(e.Reason=="create_process"&&e.Native is >0){}
        using var parent=Process.GetCurrentProcess();
        bool denied=false;
        using var child=StartOwned(exe,new StringBuilder($"\"{exe}\" -q --version"),dir,p=>{
            try{using var service=CheckService(p.Id,parent,exe);}
            catch(WrongRole){denied=true;}
        });
        await child.WaitForExitAsync(ct);
        Require(denied&&child.ExitCode==0&&await DrainWindow());
    }
    internal static bool Running(SafeProcessHandle h){
        Require(!h.IsInvalid&&!h.IsClosed);
        return WaitForSingleObject(h,0) switch{0=>false,258=>true,_=>throw new InvalidDataException()};
    }
    // Query flags only after verifying this job, the signed build path, direct
    // parent and lifetime. The role is an additional constraint, never evidence by itself.
    internal sealed class WrongRole:InvalidOperationException;
    internal SafeProcessHandle CheckService(int id,Process root,string exe){
        const uint queryLimited=0x1000,synchronize=0x100000;
        var h=OpenProcess(queryLimited|synchronize,false,id);
        try{
            Require(handle!=0&&Running(h)&&IsProcessInJob(h,handle,out bool ours)&&ours&&
                !root.HasExited&&id!=root.Id&&GetProcessTimes(h,out long born,out _,out _,out _)&&born>=root.StartTime.ToFileTimeUtc());
            int chars=32768;var name=new StringBuilder(chars);
            Require(QueryFullProcessImageNameW(h.DangerousGetHandle(),0,name,ref chars)&&name.ToString().Equals(exe,StringComparison.OrdinalIgnoreCase));
            const int size=65552;
            var buf=Marshal.AllocHGlobal(size);
            try{
                int basic=Marshal.SizeOf<BasicInfo>(),header=Marshal.SizeOf<UnicodeText>();
                Require(NtQueryInformationProcess(h,0,buf,basic,out int count)==0&&count==basic);
                var info=Marshal.PtrToStructure<BasicInfo>(buf);
                Require(info.Id==(nuint)id&&info.Parent==(nuint)root.Id);
                Require(NtQueryInformationProcess(h,60,buf,size,out int bytes)==0&&bytes>=header&&bytes<=size);
                var text=Marshal.PtrToStructure<UnicodeText>(buf);
                int n=text.Length;
                Require(n>0&&n%2==0&&n<=text.Capacity&&text.Buffer>=buf+header&&text.Buffer<=buf+bytes-n);
                var args=Marshal.PtrToStringUni(text.Buffer,n/2).Split(' ',StringSplitOptions.RemoveEmptyEntries);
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
    internal string? Build{get;private set;}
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
    [DllImport("kernel32",CharSet=CharSet.Unicode,SetLastError=true)]static extern bool CreateDirectoryW(string dir,nint security);
    static FileStream Open(string path,string kind){
        try{return File.OpenRead(EngineFile.Local(path));}
        catch(Exception ex)when(ex is FileNotFoundException or DirectoryNotFoundException){throw new EdgeStartFailure(kind+"_missing");}
        catch{throw new EdgeStartFailure(kind+"_unreadable");}
    }
    static string VersionOf(FileStream image,string reason){
        var v=FileVersionInfo.GetVersionInfo(image.Name);
        if(v.FileVersion==null||v.ProductVersion!=v.FileVersion)throw new EdgeStartFailure(reason);
        return v.FileVersion;
    }
    static string Hash(FileStream file)=>Convert.ToHexString(SHA256.HashData(file));
    // Never choose a directory based on unchecked metadata. Hold both files
    // read-only across creation, assignment, image verification and resume.
    internal static string WithPinnedBuild(Action<string>? start){
        string stage="executable_unreadable";
        try{
            using var image=Open(Exe,"executable");
            var build=VersionOf(image,"version_unsupported");
            if(!EdgePair.Known(build))throw new EdgeStartFailure("version_unsupported");
            var exeHash=Hash(image);
            if(!EdgePair.MatchesImage(build,exeHash))throw new EdgeStartFailure("executable_hash");
            stage="library_unreadable";
            using var dll=Open(Path.Combine(BrowserRoot,build,"msedge.dll"),"library");
            var code=EdgePair.Match(build,exeHash,VersionOf(dll,"library_version"),Hash(dll));
            if(code!="ok")throw new EdgeStartFailure(code);
            stage="process_setup";
            start?.Invoke(build);
            return build;
        }catch(EdgeStartFailure){throw;}
        catch(System.ComponentModel.Win32Exception e){throw new EdgeStartFailure(stage,e.NativeErrorCode);}
        catch{throw new EdgeStartFailure(stage);}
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
        WithPinnedBuild(build=>{
            Build=build;
            string dir;
            try{dir=EngineFile.Local(Path.Combine(AppContext.BaseDirectory,".edge-"+Guid.NewGuid().ToString("N")));}
            catch{throw new EdgeStartFailure("profile_path");}
            EdgeStartFailure.Check(CreateDirectoryW(dir,0),"profile_create");
            home=dir;
            root=job.OpenWindow(Exe,dir,port);
            OnExit(root,exited);
            if(root.HasExited)throw new EdgeStartFailure("early_exit");
        });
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
