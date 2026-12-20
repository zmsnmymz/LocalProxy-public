using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace DshProxy.Runtime;

public sealed record ComponentState(string Name,string State,long? WorkingMiB);
public sealed record LocalStatus(DateTimeOffset Captured,string SystemProxy,string Pac,string Uu,ComponentState[] Components)
{
    public bool? UuDetected {get;init;}
}
internal sealed record Seen(string Name,int Pid,long Bytes);
[SupportedOSPlatform("windows")]
internal static class WindowsStatus
{
    [StructLayout(LayoutKind.Sequential)] struct OptionList
    {
        internal int Size;
        internal IntPtr Connection;
        internal int Count,Error;
        internal IntPtr Options;
    }
    [StructLayout(LayoutKind.Explicit,Size=16)] struct Option
    {
        [FieldOffset(0)] internal int Code;
        [FieldOffset(8)] internal int Flags;
    }
    [DllImport("wininet.dll",EntryPoint="InternetQueryOptionW",SetLastError=true)]
    static extern bool Query(IntPtr h,int kind,ref OptionList list,ref int size);
    static string Proxy()
    {
        if(!Environment.Is64BitProcess)return "未知";
        int size=Marshal.SizeOf<OptionList>();
        var list=new OptionList{Size=size,Count=1,Options=Marshal.AllocHGlobal(Marshal.SizeOf<Option>())};
        try{
            Marshal.StructureToPtr(new Option{Code=10},list.Options,false);
            if(!Query(IntPtr.Zero,75,ref list,ref size))return "未知";
            int flags=Marshal.PtrToStructure<Option>(list.Options).Flags;
            List<string> modes=[];
            if((flags&4)!=0)modes.Add("自动配置脚本");
            if((flags&2)!=0)modes.Add("手动代理");
            if((flags&8)!=0)modes.Add("自动检测");
            return modes.Count>0?string.Join("、",modes):(flags&1)!=0?"未启用代理":"未知";
        }finally{Marshal.FreeHGlobal(list.Options);}
    }

    // WMI evaluates the suffix filters locally. Never request a command line, path or user name.
    static readonly (string Name,string Exe,string? Suffix)[] targets=[
        ("自动配置服务","pythonw.exe","serve_pac.py"),("主守护","powershell.exe","proxy_guard.ps1"),
        ("转发守护","powershell.exe","pool_guard.ps1"),("本机转发","python.exe","pool_v2.py"),
        ("会话桥接","pythonw.exe","bridge.py"),("UU 主程序","uu.exe",null)];
    static Seen[] Find()
    {
        List<Seen> list=[];
        dynamic locator=Activator.CreateInstance(Type.GetTypeFromProgID("WbemScripting.SWbemLocator",true)!)!;
        dynamic? svc=null;
        try{
            svc=locator.ConnectServer(".",@"root\cimv2");
            foreach(var t in targets)
            {
                string filter="Name='"+t.Exe+"'";
                if(t.Suffix is not null){
                    var tail=t.Suffix.Replace("_","[_]");
                    filter+=@" AND (CommandLine LIKE '%\\"+tail+@"' OR CommandLine LIKE '%\\"+tail+"\"')";
                }
                dynamic result=svc.ExecQuery("SELECT ProcessId,WorkingSetSize FROM Win32_Process WHERE "+filter,"WQL",16);
                try{
                    foreach(dynamic item in result)
                    {
                        try{ list.Add(new(t.Name,Convert.ToInt32(item.Properties_.Item("ProcessId").Value),Convert.ToInt64(item.Properties_.Item("WorkingSetSize").Value))); }
                        finally{Marshal.ReleaseComObject(item);}
                    }
                }finally{Marshal.ReleaseComObject(result);}
            }
        }finally{if(svc!=null)Marshal.ReleaseComObject(svc);Marshal.ReleaseComObject(locator);}
        return list.ToArray();
    }
    static readonly object sync=new();
    static Task<Seen[]>? inFlight;
    static Task<Seen[]> OneQuery()
    {
        lock(sync){
            if(inFlight is null || inFlight.IsCompleted)inFlight=Task.Run(Find);
            return inFlight;
        }
    }
    internal static async Task<LocalStatus> Capture(CancellationToken ct)
    {
        string system;
        try{system=Proxy();}catch{system="未知";}
        Seen[]? found;
        try{found=await OneQuery().WaitAsync(TimeSpan.FromSeconds(2.8),ct).ConfigureAwait(false);}
        catch(Exception)when(!ct.IsCancellationRequested){found=null;}
        ct.ThrowIfCancellationRequested();
        string pac="未核实服务身份，未请求",uu="状态未知";
        List<ComponentState> components=[];
        TcpOwner[] table;
        try{table=TcpOwner.Table();}catch{table=[];}
        foreach(var target in targets)
        {
            var rows=found?.Where(v=>v.Name==target.Name).ToArray()??[];
            var status=found==null?"查询不可用":rows.Length==0?"未观测到":rows.Length==1?"进程存在":"多实例，归属待核";
            if(target.Name=="UU 主程序"){
                uu=rows.Length>0?"发现 UU 进程，加速状态未知":"未确认 UU 运行，加速状态未知";
            }
            if(rows.Length==1 && target.Name=="本机转发")
                status=TcpOwner.Listener(table,8896)==rows[0].Pid?"本机监听已确认":"未确认监听";
            if(rows.Length==1 && target.Name=="自动配置服务" && rows[0].Pid==TcpOwner.Listener(table,18080))
            {
                status="监听已确认";
                try{
                    using var bound=CancellationTokenSource.CreateLinkedTokenSource(ct);
                    bound.CancelAfter(1500);
                    var key=ProcessKey.Pin(rows[0].Pid,true,null);
                    using var transport=new LocalTransport(key,true);
                    pac=await transport.PacAvailable(bound.Token).ConfigureAwait(false)?"响应正常 · 仅核对响应头":"响应异常，请检查原服务";
                }catch(IdentityException){pac="服务版本未核实，未读取";}
                catch(Exception)when(!ct.IsCancellationRequested){pac="响应未确认，自动配置可能不可用";}
            }
            components.Add(new(target.Name,status,rows.Length>0?rows.Sum(r=>r.Bytes)/1048576:null));
        }
        return new(DateTimeOffset.Now,system,pac,uu,components.ToArray()){UuDetected=found?.Any(x=>x.Name=="UU 主程序")};
    }
}
