using System.Diagnostics;
using System.Text;
using DshProxy.Core;

namespace DshProxy.Runtime;

public sealed record LiveSample(DateTimeOffset Sampled,string Version,bool Mixed,long? WorkingMiB,
    LocalStatus? Local,LiveView? Snapshot,TrafficReading? Traffic,string Issue,DateTimeOffset? GroupsAt,bool Missed=false)
{
    public long StampMs {get;init;}
    public bool Ok=>Snapshot!=null;
    public static string Rate(double? bytes)=>bytes.HasValue?Amount(bytes.Value)+"/s":"—";
    public static string Amount(double bytes){
        string[] units=["B","KiB","MiB","GiB","TiB"];
        int i=0;
        while(bytes>=1024 && i<units.Length-1){bytes/=1024;i++;}
        return $"{bytes:0.##} {units[i]}";
    }
    public string Summary(){
        StringBuilder s=new();
        s.AppendLine($"真实只读观测  {Sampled:yyyy-MM-dd HH:mm:ss zzz}");
        if(!Ok)s.AppendLine(Issue);
        if(Local!=null){
            s.AppendLine($"Windows 默认连接  {Local.SystemProxy}    自动配置服务  {Local.Pac}    {Local.Captured:HH:mm:ss}");
            s.AppendLine(Local.Uu);
            foreach(var c in Local.Components)s.AppendLine($"{c.Name}    {c.State}    {c.WorkingMiB?.ToString()??"—"} MiB");
        }
        if(Snapshot is not {} snap || Traffic is not {} t)return s.ToString();
        s.AppendLine($"Mihomo {Version}    {WorkingMiB} MiB    本机代理监听{(Mixed?"已确认":"未确认")}    {snap.Counts.Total} 条连接");
        s.AppendLine($"仅代理流量    下载 {Rate(t.DownRate)}    上传 {Rate(t.UpRate)}    本次已计下载 {Amount(t.DownBytes)}    上传 {Amount(t.UpBytes)}");
        if(Missed)s.AppendLine("采样有中断，未计中断区间。");
        s.AppendLine($"明确报告游戏会话规则命中的连接 {snap.GameSignals} 条，不能据此确认或排除 UU 加速。");
        s.AppendLine($"策略组选取  {GroupsAt:HH:mm:ss}    节点均为本次匿名编号");
        foreach(var g in snap.Groups)s.AppendLine($"{g.Name}    {g.Type}    {g.Selected}"+
            (g.Delay is int ms?$"    组历史 {ms} ms  {g.Checked:yyyy-MM-dd HH:mm:ss}":""));
        foreach(var name in new[]{"专用组","通用组","下载组"})
            s.AppendLine($"{Passive.Friendly(name)}  最近选中 {GroupsAt:HH:mm:ss}  {snap.Groups.FirstOrDefault(g=>g.Name==name)?.Selected??"未知"}    已有连接使用 {Sampled:HH:mm:ss}  {snap.Distribution(name)}");
        s.AppendLine("当前连接快照    未观测到不能推断直连、离线或应用实际可用");
        foreach(var flow in snap.Apps)s.AppendLine($"{flow.App} × {flow.Count}  {flow.Basis}  实际 {flow.Path}  {flow.SourceRule}  V2 推演 {flow.Expected}  {Passive.Category(flow.Difference)}  {flow.ApplicationConfidence}  {flow.PolicyConfidence}  {flow.Code} · {flow.Reason}");
        foreach(var reason in snap.Apps.Where(f=>f.Difference==Difference.Insufficient).GroupBy(f=>f.Reason))
            s.AppendLine($"不可比 {reason.Sum(f=>f.Count)} 条    {reason.Key}");
        var d=snap.Counts;
        s.AppendLine($"一致 {d.Same}    预期修复 {d.Repair}    待决定 {d.Pending}    未解释 {d.Unexplained}    证据不足 {d.Insufficient}");
        s.AppendLine($"运行中规则 {snap.RuleCount} 项    域名与组类别 {snap.DomainMatches} / 167");
        s.AppendLine($"运行中附加规则特征核对 {snap.Additional.Count(c=>c.Verified)} / {snap.Additional.Length}");
        return s.ToString();
    }
}
public sealed class ReadOnlyMonitor(Policy policy):IDisposable
{
    ProcessKey? key;
    LocalTransport? api;
    readonly AliasBook book=new();
    Catalog? catalog;
    LocalStatus? local;
    readonly TrafficMeter meter=new();
    long catalogTime,localTime;
    DateTimeOffset? catalogAt;
    bool missed,disposed;
    int busy;
    public static int Interval(bool background,int failures) => failures switch{
        <=0=>background?12:2,1=>background?16:4,2=>background?24:8,3=>background?32:16,_=>60};
    public async Task<LiveSample> Sample(CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        ObjectDisposedException.ThrowIf(disposed,this);
        if(Interlocked.Exchange(ref busy,1)!=0)throw new InvalidOperationException("观测正在进行");
        try{
            if(!OperatingSystem.IsWindows())throw new PlatformNotSupportedException();
            if(local==null || Environment.TickCount64-localTime>60000){
                local=await WindowsStatus.Capture(token).ConfigureAwait(false);
                localTime=Environment.TickCount64;
            }
            using var limit=CancellationTokenSource.CreateLinkedTokenSource(token);
            limit.CancelAfter(3500);
            var ct=limit.Token;
            var table=TcpOwner.Table();
            var id=ProcessKey.Pin(TcpOwner.Listener(table,9090),false,key);
            if(id!=key||api==null){
                api?.Dispose();
                api=new(id);catalog=null;
                if(key!=null && key!=id)missed=true;
                bool ok=await api.Read(ReadApi.Version,x=>x.Val("version")=="v1.19.29" &&
                     x.Field("meta").ValueKind==System.Text.Json.JsonValueKind.True,ct).ConfigureAwait(false);
                if(!ok)throw new IdentityException();
                key=id;
            }
            if(catalog==null||Environment.TickCount64-catalogTime>=10000){
                var next=await api.Read(ReadApi.Rules,x=>Catalog.Read(book,x),ct).ConfigureAwait(false);
                await api.Read(ReadApi.Groups,x=>{next.SetGroups(x);return true;},ct).ConfigureAwait(false);
                catalog=next;
                catalogTime=Environment.TickCount64;catalogAt=DateTimeOffset.Now;
            }
            var data=await api.Read(ReadApi.Connections,x=>catalog.Project(policy,x,ct),ct).ConfigureAwait(false);
            using var p=Process.GetProcessById(id.Pid);
            id.Check();
            ct.ThrowIfCancellationRequested();
            var stamp=Environment.TickCount64;
            var amount=meter.Push(data.Download,data.Upload,stamp,id.Born);
            missed|=amount.Gap;
            return new(DateTimeOffset.Now,"v1.19.29",TcpOwner.Listener(table,10809)==id.Pid,p.WorkingSet64/1048576,
                local,data,amount,"",catalogAt,missed){StampMs=stamp};
        }
        catch(Exception ex)when(!token.IsCancellationRequested)
        {
            api?.Dispose();api=null;catalog=null;meter.Break();missed=true;
            string issue=ex switch{
                LoginNeeded=>"服务需要授权，已停止读取。请保留现有认证设置，不要输入密钥。",
                IdentityException or HttpRequestException {InnerException:IdentityException} =>
                    "未能核实本机代理身份。请检查原客户端是否运行或已更新，现有网络不受影响。",
                OperationCanceledException=>"读取超时，暂时看不到线路。稍后会自动重试，无需重启代理。",
                PlatformNotSupportedException=>"只读观测需要 Windows x64。请使用离线预览。",
                InvalidDataException or System.Text.Json.JsonException=>"数据格式或大小不符合预期。请核对服务版本，当前统计已暂停。",
                _=>"暂时无法读取本机状态。请确认原客户端正常运行，稍后会自动重试。"};
            return new(DateTimeOffset.Now,"未知",false,null,local,null,null,issue,null,true){StampMs=Environment.TickCount64};
        }
        finally{Volatile.Write(ref busy,0);}
    }
    public void Dispose(){disposed=true;api?.Dispose();catalog=null;local=null;}
}
