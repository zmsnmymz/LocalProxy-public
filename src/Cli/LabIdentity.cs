using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Buffers.Binary;
using System.Text;


namespace DshProxy.Cli;

// Exclusive to the ephemeral lab. No production transport, port parameters, arbitrary URLs or redirects.
internal static class Wire
{
    public static void Require(bool ok){ if(!ok)throw new InvalidDataException(); }
    public static void Allow(int port, int assigned, Func<bool> verified){
        if(port is <20000 or >65535 || assigned!=port || !verified())throw new UnauthorizedAccessException();
    }
    public static TcpListener Listener(){
        var server=new TcpListener(IPAddress.Loopback,0){ExclusiveAddressUse=true};
        server.Start(16);
        if(((IPEndPoint)server.LocalEndpoint).Port>=20000)return server;
        server.Stop();throw new UnauthorizedAccessException();
    }
    public static int Number(TcpListener listener)=>((IPEndPoint)listener.LocalEndpoint).Port;
    [DllImport("iphlpapi.dll")]
    static extern uint GetExtendedTcpTable(byte[]? data,ref int size,bool order,int family,int kind,uint reserved);
    public static int Owner(int port,int peer=0){
        if(port<20000)throw new UnauthorizedAccessException();
        int size=0;
        Require(GetExtendedTcpTable(null,ref size,false,2,5,0)==122);
        for(int i=0;i<3 && size is >=4 and <16777216;i++){
            size+=4096;
            var buf=new byte[size];
            uint status=GetExtendedTcpTable(buf,ref size,false,2,5,0);
            if(status==122)continue;
            int count=BitConverter.ToInt32(buf);
            Require(status==0 && count>=0 && count<=(size-4)/24);
            int owner=0;
            for(int row=0;row<count;row++){
                var r=buf.AsSpan(4+24*row,24);
                if(BinaryPrimitives.ReadUInt16BigEndian(r.Slice(8))!=port ||
                   BitConverter.ToInt32(r)!=(peer==0?2:5))continue;
                if(peer!=0 && (BinaryPrimitives.ReadUInt16BigEndian(r.Slice(16))!=peer ||
                    BitConverter.ToUInt32(r.Slice(12))!=0x0100007f))continue;
                if(BitConverter.ToUInt32(r.Slice(4))!=0x0100007f || owner!=0)return -1;
                owner=BitConverter.ToInt32(r.Slice(20));
            }
            return owner;
        }
        throw new InvalidDataException();
    }
    public static async Task<TcpClient> Connect(int assigned,int pid,Func<bool> same,CancellationToken ct){
        Allow(assigned,assigned,()=>same()&&Owner(assigned)==pid);
        var socket=new TcpClient(AddressFamily.InterNetwork){NoDelay=true};
        try{
            await socket.ConnectAsync(IPAddress.Loopback,assigned,ct);
            var peer=((IPEndPoint)socket.Client.LocalEndPoint!).Port;
            Allow(assigned,assigned,()=>same()&&Owner(assigned,peer)==pid);
            return socket;
        }catch{socket.Dispose();throw;}
    }
    public static ValueTask Send(Stream s,string value,CancellationToken ct)=>s.WriteAsync(Encoding.ASCII.GetBytes(value),ct);
    public static async Task<string> Read(Stream s, CancellationToken ct,bool headers=false){
        byte[] data=new byte[4096];
        for(int n=1;n<=data.Length;n++){
            if(await s.ReadAsync(data.AsMemory(n-1,1),ct)==0)throw new EndOfStreamException();
            if(data[n-1]==10 && (!headers || (n>=4 && data.AsSpan(n-4,4).SequenceEqual("\r\n\r\n"u8))))
                return Encoding.ASCII.GetString(data,0,n).TrimEnd('\r','\n');
        }
        throw new InvalidDataException();
    }
}

// Kill-on-close only covers children created in this run. The process starts suspended, is assigned,
// and can execute only after containment. A failed assignment never leaves a running process.
internal sealed class LabJob:IDisposable
{
    [StructLayout(LayoutKind.Sequential)]
    struct StartInfo {
        public int Size; public IntPtr Reserved,Desktop,Title;
        public int X,Y,W,H,XChars,YChars,Fill,Flags;
        public short Show,Cb;public IntPtr Extra,Input,Output,Error;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct Child {public IntPtr Process,Thread;public int Pid,Tid;}
    [DllImport("kernel32",CharSet=CharSet.Unicode,SetLastError=true)]
    static extern bool CreateProcessW(string file,StringBuilder cmd,IntPtr a,IntPtr b,bool inherit,uint flags,
        IntPtr environment,string dir,ref StartInfo si,out Child child);
    [DllImport("kernel32")]static extern IntPtr CreateJobObjectW(IntPtr unused,IntPtr name);
    [DllImport("kernel32")]static extern bool SetInformationJobObject(IntPtr job,int type,byte[] data,int length);
    [DllImport("kernel32")]static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);
    [DllImport("kernel32")]static extern uint ResumeThread(IntPtr thread);
    [DllImport("kernel32")]static extern bool TerminateProcess(IntPtr process,uint code);
    [DllImport("kernel32")]static extern bool CloseHandle(IntPtr handle);
    IntPtr handle;
    public LabJob(){
        if(!Environment.Is64BitProcess || !OperatingSystem.IsWindows())throw new PlatformNotSupportedException();
        handle=CreateJobObjectW(IntPtr.Zero,IntPtr.Zero);
        var limits=new byte[144]; // x64 JOBOBJECT_EXTENDED_LIMIT_INFORMATION.BasicLimitInformation.LimitFlags
        BinaryPrimitives.WriteInt32LittleEndian(limits.AsSpan(16),0x2000);
        if(handle==IntPtr.Zero || !SetInformationJobObject(handle,9,limits,limits.Length)){
            Dispose();throw new InvalidOperationException();
        }
    }
    public Process Start(string exe,string dir,bool validate){
        var si=new StartInfo{Size=Marshal.SizeOf<StartInfo>()};
        var env=Marshal.StringToHGlobalUni(string.Join('\0',new[]{"APPDATA","HOME","LOCALAPPDATA","SystemDrive","SystemRoot","TEMP","TMP","USERPROFILE","WINDIR"}
            .Select(k=>k+"="+(k is "SystemDrive" or "SystemRoot" or "WINDIR"?Environment.GetEnvironmentVariable(k):dir)))+"\0\0");
        try{
            var cmd=new StringBuilder($"\"{exe}\" {(validate?"-t":"")} -d \"{dir}\" -f \"{Path.Combine(dir,"lab.yaml")}\"");
            Wire.Require(CreateProcessW(exe,cmd,0,0,false,0x08000404,env,dir,ref si,out var c));
            try{
                Wire.Require(AssignProcessToJobObject(handle,c.Process));
                var p=Process.GetProcessById(c.Pid);
                _=p.Handle;
                Wire.Require(ResumeThread(c.Thread)!=uint.MaxValue);
                return p;
            }catch{TerminateProcess(c.Process,2);throw;}
            finally{CloseHandle(c.Thread);CloseHandle(c.Process);}
        }finally{Marshal.FreeHGlobal(env);}
    }
    public void Dispose(){if(handle!=0){CloseHandle(handle);handle=0;}}
}
