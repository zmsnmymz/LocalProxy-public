using System.Buffers.Binary;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;
using static DshProxy.Desktop.Proxy.Wire;

namespace DshProxy.Desktop.Proxy;

// Every launch has a private, non-inheritable job. Only the specified pipes and NUL reach the suspended child.
internal sealed partial class KernelJob:IDisposable
{
    [StructLayout(LayoutKind.Sequential)]
    struct StartInfo {
        public int Size; public IntPtr Reserved,Desktop,Title;
        public int X,Y,W,H,XChars,YChars,Fill,Flags;
        public short Show,Cb;public IntPtr Extra,Input,Output,Error,Attributes;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct Child {public IntPtr Process,Thread;public int Pid,Tid;}
    [DllImport("kernel32",CharSet=CharSet.Unicode,SetLastError=true)]
    static extern bool CreateProcessW(string file,StringBuilder cmd,IntPtr a,IntPtr b,bool inherit,uint flags,
        IntPtr environment,string dir,ref StartInfo si,out Child child);
    [DllImport("kernel32")]static extern IntPtr CreateJobObjectW(IntPtr unused,IntPtr name);
    [DllImport("kernel32")]static extern bool SetInformationJobObject(IntPtr job,int type,byte[] data,int length);
    [DllImport("kernel32",SetLastError=true)]static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);
    [DllImport("kernel32",SetLastError=true)]static extern uint ResumeThread(IntPtr thread);
    [DllImport("kernel32")]static extern bool TerminateProcess(IntPtr process,uint code);
    [DllImport("kernel32")]static extern bool CloseHandle(IntPtr handle);
    [DllImport("kernel32")]static extern bool InitializeProcThreadAttributeList(nint list,int n,int flags,ref nuint bytes);
    [DllImport("kernel32")]static extern bool UpdateProcThreadAttribute(nint list,uint flags,nuint key,nint val,nuint size,nint prev,nint ret);
    [DllImport("kernel32")]static extern void DeleteProcThreadAttributeList(nint list);
    [DllImport("kernel32")]static extern bool SetHandleInformation(nint h,int mask,int flags);
    [DllImport("kernel32",CharSet=CharSet.Unicode)]static extern SafeFileHandle CreateFileW(string path,uint access,uint sharing,nint attr,uint create,uint flags,nint templateFile);
    [DllImport("kernel32",CharSet=CharSet.Unicode,SetLastError=true)]static extern bool QueryFullProcessImageNameW(nint process,uint flags,StringBuilder name,ref int length);
    nint handle;
    public KernelJob(){
        if(!Environment.Is64BitProcess || !OperatingSystem.IsWindows())throw new PlatformNotSupportedException();
        handle=CreateJobObjectW(0,0);
        var limits=new byte[144];
        BinaryPrimitives.WriteInt32LittleEndian(limits.AsSpan(16),0x2000);
        if(handle==0 || !SetInformationJobObject(handle,9,limits,limits.Length)){
            Dispose();throw new InvalidOperationException();
        }
    }
    internal string FixtureLog="";
    async Task Capture(AnonymousPipeServerStream pipe){
        using(pipe)using(var lines=new StreamReader(pipe)){
            try{
                while(await lines.ReadLineAsync() is {} line){
                    foreach(var word in new[]{"fingerprint","mismatch","deadline","unknown authority","expired","invalid","certificate","tls","auth","timeout","refused","reject","direct","Choice","error","warn","failed","closed","TCP","handshake","connect","UDP","no such","x509","denied","private"})
                        if(line.Contains(word,StringComparison.OrdinalIgnoreCase)&&!FixtureLog.Contains(" "+word,StringComparison.Ordinal))FixtureLog+=" "+word;
                }
            }catch(IOException){}
        }
    }
    public Process Launch(string exe,string dir,byte[] config,bool diagnose)=>Start(exe,dir,config,diagnose,null,null);
    internal Process LaunchCurl(string exe,string dir,byte[] config,AnonymousPipeServerStream results,Action<Process> bind)
        =>Start(exe,dir,config,false,results,bind);
    Process Start(string exe,string dir,byte[] config,bool diagnose,AnonymousPipeServerStream? results,Action<Process>? bind){
        using var input=new AnonymousPipeServerStream(PipeDirection.Out,HandleInheritability.Inheritable,65536);
        using var nul=CreateFileW("NUL",0x40000000,3,0,3,0,0);
        Require(!nul.IsInvalid && SetHandleInformation(nul.DangerousGetHandle(),1,1));
        var si=new StartInfo{Size=Marshal.SizeOf<StartInfo>(),Flags=0x100,Input=input.ClientSafePipeHandle.DangerousGetHandle(),
            Output=nul.DangerousGetHandle(),Error=nul.DangerousGetHandle()};
        var diagnostic=diagnose?new AnonymousPipeServerStream(PipeDirection.In,HandleInheritability.Inheritable,65536):null;
        if(diagnostic!=null)si.Output=si.Error=diagnostic.ClientSafePipeHandle.DangerousGetHandle();
        if(results!=null)si.Output=results.ClientSafePipeHandle.DangerousGetHandle();
        var env=Marshal.StringToHGlobalUni(string.Join('\0',new[]{"APPDATA","HOME","LOCALAPPDATA","SystemDrive","SystemRoot","TEMP","TMP","USERPROFILE","WINDIR"}
            .Select(k=>k+"="+(k is "SystemDrive" or "SystemRoot" or "WINDIR"?Environment.GetEnvironmentVariable(k):dir)))+"\0\0");
        nuint bytes=0;InitializeProcThreadAttributeList(0,1,0,ref bytes);
        var list=Marshal.AllocHGlobal((nint)bytes);int length=si.Output==si.Error?16:24;
        var values=Marshal.AllocHGlobal(length);
        try{
            Require(InitializeProcThreadAttributeList(list,1,0,ref bytes));si.Attributes=list;
            Marshal.WriteIntPtr(values,0,si.Input);Marshal.WriteIntPtr(values,8,si.Output);
            if(length==24)Marshal.WriteIntPtr(values,16,si.Error);
            Require(UpdateProcThreadAttribute(list,0,0x20002,values,(nuint)length,0,0));
            var cmd=results!=null?new StringBuilder($"\"{exe}\" -q --config -"):new StringBuilder($"\"{exe}\" -d \"{dir}\" -f -");
            Require(CreateProcessW(exe,cmd,0,0,true,0x08080404,env,dir,ref si,out var c));
            Process? child=null;
            try{
                Require(AssignProcessToJobObject(handle,c.Process));
                child=Process.GetProcessById(c.Pid);_=child.Handle;
                input.DisposeLocalCopyOfClientHandle();
                if(diagnostic!=null){diagnostic.DisposeLocalCopyOfClientHandle();_=Task.Run(()=>Capture(diagnostic));}
                results?.DisposeLocalCopyOfClientHandle();
                if(bind!=null){
                    int chars=32768;
                    var actual=new StringBuilder(chars);
                    Require(QueryFullProcessImageNameW(c.Process,0,actual,ref chars)&&actual.ToString().Equals(exe,StringComparison.OrdinalIgnoreCase));
                    bind(child);
                }
                Require(ResumeThread(c.Thread)!=uint.MaxValue);
                input.Write(config);
                return child;
            }catch{TerminateProcess(c.Process,2);child?.Dispose();throw;}
            finally{CloseHandle(c.Thread);CloseHandle(c.Process);}
        }finally{
            CryptographicOperations.ZeroMemory(config);
            if(si.Attributes!=0)DeleteProcThreadAttributeList(list);
            Marshal.FreeHGlobal(values);Marshal.FreeHGlobal(list);Marshal.FreeHGlobal(env);
        }
    }
    public void Dispose(){var h=Interlocked.Exchange(ref handle,0);if(h!=0)CloseHandle(h);}
}
