using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using DshProxy.Runtime;

namespace DshProxy.Desktop;
public partial class Shell
{
    // Invoked only with the exact explicit --verify-live switch, never by the offline test suite.
    [StructLayout(LayoutKind.Sequential)]
    struct Io { public ulong Reads,Writes,Other,ReadBytes,WriteBytes,OtherBytes; }
    [DllImport("kernel32.dll")] static extern bool GetProcessIoCounters(IntPtr process,out Io io);
    sealed record WindowData(int Frames,TimeSpan Cpu,long Time,double Working,double Private,ulong Written,int Handles,int Threads,int Tasks);
    WindowData Cost()
    {
        using var p=Process.GetCurrentProcess();
        if(!GetProcessIoCounters(p.Handle,out var io))throw new InvalidOperationException();
        return new(frames,p.TotalProcessorTime,Stopwatch.GetTimestamp(),p.WorkingSet64/1048576.0,
            p.PrivateMemorySize64/1048576.0,io.WriteBytes,p.HandleCount,p.Threads.Count,activeSamplers);
    }
    public async Task VerifyLive(){
        Directory.CreateDirectory(captureDir);
        EnableTray(false);
        Left=-24000;Top=-24000;WindowStartupLocation=WindowStartupLocation.Manual;ShowInTaskbar=false;ShowActivated=false;
        Show();WaitForPaint();
        var dpi=VisualTreeHelper.GetDpi(Root);
        Press(DemoButton);WaitForPaint();
        if(!demo||!connected)throw new InvalidOperationException();
        Press(LiveButton);WaitForPaint();
        if(!live||demo||connected||game!=-1||share.Enabled||TrafficLabel.Text!="代理流量")throw new InvalidOperationException();
        var deadline=DateTime.UtcNow.AddSeconds(18);
        while(frames<3 && DateTime.UtcNow<deadline)await Task.Delay(120);
        if(latest is not {Ok:true,Traffic.DownRate:not null,Snapshot:not null} || frames<3)
            throw new InvalidDataException();
        var perf=new StringBuilder();
        perf.AppendLine($"实际桌面进程  ·  {DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss zzz}   ·   {Environment.ProcessorCount} 个逻辑处理器");
        async Task Measure(string phase,int ms){
            var first=Cost();
            await Task.Delay(ms);
            var end=Cost();
            double wall=Stopwatch.GetElapsedTime(first.Time,end.Time).TotalSeconds;
            double load=(end.Cpu-first.Cpu).TotalSeconds*100.0/wall;
            perf.AppendLine($"{phase}   {wall:0.00} 秒    {end.Frames-first.Frames} 次读取    CPU 时间 {(end.Cpu-first.Cpu).TotalMilliseconds:0.0} ms");
            perf.AppendLine($"占一核 {load:0.000}%    占整机 {load/Environment.ProcessorCount:0.000}%    工作集 {first.Working:0.0} → {end.Working:0.0} MiB    私有内存 {first.Private:0.0} → {end.Private:0.0} MiB");
            perf.AppendLine($"句柄 {first.Handles} → {end.Handles}    线程 {first.Threads} → {end.Threads}    运行中采样任务 {first.Tasks} → {end.Tasks}");
            perf.AppendLine($"进程写入 I/O 增量 {end.Written-first.Written} 字节（含设备及网络，不能直接换算为磁盘写入）");
        }
        await Measure("前台首页",35000);
        ToTray(this,new RoutedEventArgs());
        int earlier=frames;
        await Measure("收至托盘",30000);
        if(frames-earlier>4 || frames-earlier<1)throw new InvalidDataException();
        Show();WaitForPaint();
        await Task.Delay(4500);
        if(latest is not {Ok:true,Snapshot:{} snap} frame || samples.Count<12 || snap.Counts.Total!=snap.Apps.Sum(f=>f.Count))throw new InvalidDataException();
        SaveScreen("live",dpi);
        File.WriteAllText(Path.Combine(captureDir,"观测快照.txt"),frame.Summary(),Encoding.UTF8);
        File.WriteAllLines(Path.Combine(captureDir,"附加规则.csv"),
            new[]{"原序号,类型,业务特征,运行核对,处理范围"}.Concat(snap.Additional.Select(x=>$"{x.Position},{x.Type},{x.Purpose},{(x.Verified?"特征匹配":"待查")},{x.Handling}")),Encoding.UTF8);
        File.WriteAllLines(Path.Combine(captureDir,"应用对照.csv"),
            new[]{"连接时间,应用分类,识别依据,连接数,观测路径,原规则类别,V2预期,对照,最近选中取样,归属判断,策略判断,策略编号,独立依据"}.Concat(snap.Apps.Select(f=>
            $"{frame.Sampled:yyyy-MM-dd HH:mm:ss},{f.App},{f.Basis},{f.Count},{f.Path},{f.SourceRule},{f.Expected},{Passive.Category(f.Difference)},{frame.GroupsAt:yyyy-MM-dd HH:mm:ss},{f.ApplicationConfidence},{f.PolicyConfidence},{f.Code},{f.Reason}")),Encoding.UTF8);
        Theme(true);WaitForPaint();SaveScreen("live-dark",dpi);
        Nav.SelectedIndex=2;WaitForPaint();SaveScreen("apps-dark",dpi);
        Theme(false);WaitForPaint();SaveScreen("apps",dpi);
        var more=Find<Expander>(Extra).FirstOrDefault(x=>(string?)x.Header=="查看判断依据");
        if(more!=null){
            more.IsExpanded=true;WaitForPaint();Scroll.ScrollToVerticalOffset(194);WaitForPaint();SaveScreen("evidence",dpi);
            if(evidenceOpen.Count<1)throw new InvalidDataException();
        }
        Nav.SelectedIndex=1;WaitForPaint();SaveScreen("lines",dpi);
        if(snap.Nodes.Length>0){
            var btn=Find<Button>(nodeList!).First(x=>x.Content is string title && title.Contains("收藏"));
            Press(btn);WaitForPaint();
            if(stars.Count!=1)throw new InvalidDataException();
            Press(Find<Button>(Extra).First(x=>(x.Content as TextBlock)?.Text=="已收藏"));WaitForPaint();
            if(filter!="已收藏" || !stars.Any())throw new InvalidDataException();
            var field=Find<TextBox>(Extra).Single();
            field.Text="no match";WaitForPaint();if(nodeList!.Children.Count!=0)throw new InvalidDataException();
            field.Text="";WaitForPaint();SaveScreen("saved",dpi);
        }
        Nav.SelectedIndex=3;WaitForPaint();SaveScreen("live-games",dpi);
        Nav.SelectedIndex=4;WaitForPaint();SaveScreen("system",dpi);
        Nav.SelectedIndex=5;WaitForPaint();SaveScreen("live-settings",dpi);
        Nav.SelectedIndex=0;Width=885;Height=635;WaitForPaint();SaveScreen("live-compact",dpi);
        Width=1300;Height=900;WaitForPaint();SaveScreen("live-large",dpi);

        var previous=watchTask!;
        Press(Power);WaitForPaint();
        await previous.WaitAsync(TimeSpan.FromSeconds(5));
        if(live||demo||latest!=null||samples.Count!=0||stars.Count!=0||filter!="全部"||Ping.Text!="—"||tray!.Text.Contains("条"))throw new InvalidDataException();
        Press(DemoButton);WaitForPaint();
        if(!demo||live||latest!=null||NodeName.Text!="东京 01")throw new InvalidDataException();
        Change(Experience.Live);var cancel=watchTask!;Change(Experience.Preview);
        await cancel.WaitAsync(TimeSpan.FromSeconds(5));
        if(live||demo||latest!=null||samples.Count!=0)throw new InvalidDataException();
        if(evidenceOpen.Count!=0)throw new InvalidDataException();
        var begin=Cost();
        for(int i=0;i<12;i++){Change(Experience.Live);Change(Experience.Preview);}
        await watchTask!.WaitAsync(TimeSpan.FromSeconds(6));
        if(activeSamplers!=0 || frames!=0 || peakSamplers!=1)throw new InvalidDataException();
        var end=Cost();
        perf.AppendLine($"12 轮快速进入并取消    {Stopwatch.GetElapsedTime(begin.Time,end.Time).TotalSeconds:0.00} 秒    CPU {(end.Cpu-begin.Cpu).TotalMilliseconds:0} ms    采样峰值 {peakSamplers}    结束 {activeSamplers}");
        for(int i=1;i<=3;i++){
            Change(Experience.Live);
            var deadline2=DateTime.UtcNow.AddSeconds(10);
            while(frames<1 && DateTime.UtcNow<deadline2)await Task.Delay(100);
            if(latest is not {Ok:true} || activeSamplers!=1)throw new InvalidDataException();
            await Measure($"第 {i} 轮前台",2300);
            ToTray(this,new RoutedEventArgs());
            await Measure($"第 {i} 轮托盘",2700);
            Show();WaitForPaint();
            await Measure($"第 {i} 轮恢复",2400);
            var last=watchTask!;
            Change(Experience.Preview);
            await last.WaitAsync(TimeSpan.FromSeconds(6));
            if(live || latest!=null || activeSamplers!=0 || frames!=0 || samples.Count!=0 || peakSamplers!=1)throw new InvalidDataException();
            await Measure($"第 {i} 轮停止",800);
        }
        await Measure("离线预览",5000);
        if(frames!=0)throw new InvalidDataException();
        File.WriteAllText(Path.Combine(captureDir,"性能.txt"),perf.ToString(),Encoding.UTF8);
        File.WriteAllText(Path.Combine(captureDir,"live-ok.txt"),"Live UI: navigation, mode separation, tray, favorites, filter, search, cancellation and cleanup passed.");
        Close();
    }
    static IEnumerable<T> Find<T>(DependencyObject root)where T:DependencyObject
    {
        if(root is T result)yield return result;
        for(int i=0;i<VisualTreeHelper.GetChildrenCount(root);i++)
            foreach(var x in Find<T>(VisualTreeHelper.GetChild(root,i)))yield return x;
    }
}
