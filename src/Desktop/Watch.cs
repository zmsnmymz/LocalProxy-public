using System.Windows;
using System.Windows.Controls;
using System.Windows.Automation;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Diagnostics;
using System.IO;
using DshProxy.Runtime;

namespace DshProxy.Desktop;

public partial class Shell
{
    CancellationTokenSource? watchStop;
    CancellationTokenSource? wait;
    Task? watchTask;
    LiveSample? latest;
    readonly RateTimeline timeline=new();
    IReadOnlyList<RatePoint> samples=>timeline.Points;
    readonly SemaphoreSlim oneSampler=new(1,1);
    int activeSamplers,peakSamplers;
    bool homeReady;
    readonly List<TextBlock> rateLabels=[],appLabels=[];
    readonly HashSet<string> evidenceOpen=[];
    readonly HashSet<string> stars=[];
    string search="",filter="全部";
    StackPanel? nodeList;
    TextBlock? nodeHelp;
    Action? updateNodes;
    readonly Dictionary<string,BitmapSource?> localIcons=[];
    int epoch;
    int frames;
    bool Backgrounded=>!IsVisible || WindowState==WindowState.Minimized;
    void ToggleWatch(object sender,RoutedEventArgs e)=>Change(live?Experience.Preview:Experience.Live);
    void Wake(){
        if(Backgrounded)return;
        if(!live){RefreshCoexistence();return;}
        wait?.Cancel();
        if(latest!=null)UpdateVisible();
    }
    void Change(Experience next)
    {
        if(next==experience)return;
        if(link.Active){Alert("我的代理仍在使用。请先断开，再进入其他模式。","返回首页",()=>Nav.SelectedIndex=0);return;}
        ++epoch;
        playback=new();playButtons.Clear();
        FinishCost();watchStop?.Cancel();watchStop=null;wait=null;
        experience=next;
        latest=null;evidenceOpen.Clear();rateLabels.Clear();appLabels.Clear();homeReady=false;timeline.Reset();Trend.SetData(samples,dark);stars.Clear();search="";filter="全部";frames=0;
        localIcons.Clear();nodeList=null;nodeHelp=null;updateNodes=null;
        connected=demo;node=0;game=-1;preferences.Clear();share=share with{Enabled=false};
        nodes=new([new("模拟主节点",true,true,true),new("模拟备用",true,true,true),new("模拟过期证书",true,true,false)]);
        client=default;mode=default;failure=default;tool=0;history.Clear();drill="尚未演练。生产版本和缓存未知。";
        inTools=professional=false;ProButton.Visibility=Visibility.Collapsed;
        Detail.IsExpanded=false;Target.Text=live?"":"store.steampowered.com";Notice.Text=SnapshotText.Text="";notification=null;
        local="未读取本机状态";
        ModeTag.Text=live?(fixtureOnly?"合成验证":"真实只读观测"):demo?"模拟演示":"离线预览";
        LiveAction.Text=live?"我的代理":"只读观测 V1";
        LiveButton.ToolTip=live?"返回离线预览，清空当前数据":"仅查看本机真实连接，不会修改线路或发起测速";
        DemoButton.Content=demo?"退出演示":"查看演示";
        DemoButton.Visibility=live?Visibility.Collapsed:Visibility.Visible;
        Power.ToolTip=live?"结束本次观测，保留实际网络连接":"在演示中体验连接或断开";
        MainIcon.Data=Geometry.Parse(live?"M 8,4 L 8,27 M 22,4 L 22,27":"M16,2 L16,15 M9,6 A12.5,12.5 0 1 0 23,6");
        NodeLabel.Text=live?"通用线路 · 最近选中":"当前节点";
        AreaLabel.Text=live?"AI 专用线路":"地区";
        PingLabel.Text=live?"连接数":"延迟";
        TrafficLabel.Text=live?"代理流量":"网络用量";
        Trend.Visibility=live?Visibility.Visible:Visibility.Collapsed;
        SplitMore.Content=live?"所有连接  ›":"管理分流  ›";
        if(tray!=null)tray.Text="DshProxy · "+ModeTag.Text;
        Adapt();
        HeroDot.Fill=BrushOf("#8DE3CF");
        if(Nav.SelectedIndex!=0)Nav.SelectedIndex=0;else PaintPage();
        if(live){
            watchStop=new();
            watchTask=Watch(watchStop,epoch);
        }
    }
    async Task Watch(CancellationTokenSource stop,int generation)
    {
        using var monitor=fixtureOnly?null:new ReadOnlyMonitor(policy);
        var ct=stop.Token;
        int failures=0;
        bool entered=false;
        try{
            await oneSampler.WaitAsync(ct);entered=true;
            peakSamplers=Math.Max(peakSamplers,++activeSamplers);
            long nextAllowed=0;
            while(!ct.IsCancellationRequested){
                long delay=nextAllowed-Environment.TickCount64;
                if(delay>0)await Task.Delay(TimeSpan.FromMilliseconds(delay),ct);
                var frame=monitor==null?await OfflineFrame():await Task.Run(()=>monitor.Sample(ct),ct);
                if(!live || ct.IsCancellationRequested || generation!=epoch)return;
                nextAllowed=frame.StampMs+1500;
                latest=frame;frames++;RecordCost(frame);
                failures=frame.Ok?0:failures+1;
                timeline.Push(frame.StampMs,frame.Traffic??new(null,null,0,0,true));
                if(tray!=null)tray.Text=frame.Ok?
                   $"DshProxy · 只读  {frame.Snapshot!.Counts.Total} 条\n↓ {LiveSample.Rate(frame.Traffic?.DownRate)}  ↑ {LiveSample.Rate(frame.Traffic?.UpRate)}\n{frame.Sampled:HH:mm:ss} · 仅代理":
                   "DshProxy · 暂时无法读取代理状态";
                if(!Backgrounded)UpdateVisible();
                using var pause=CancellationTokenSource.CreateLinkedTokenSource(ct);
                wait=pause;
                try{await Task.Delay(TimeSpan.FromSeconds(ReadOnlyMonitor.Interval(Backgrounded,failures)),pause.Token);}
                catch(OperationCanceledException)when(!ct.IsCancellationRequested){}
                finally{if(wait==pause)wait=null;}
            }
        }catch(OperationCanceledException)when(ct.IsCancellationRequested){}
        catch(Exception){
            if(generation==epoch && live && !ct.IsCancellationRequested){
                latest=null;Trend.SetData([],dark);timeline.Reset();PaintPage();
                Footer.Text="观测已停止。请退出观测后重试，当前网络未改变。";
                if(tray!=null)tray.Text="DshProxy · 观测已停止";
            }
         }finally{if(entered){activeSamplers--;oneSampler.Release();}if(watchStop==stop){FinishCost();watchStop=null;}stop.Dispose();}
    }
    void UpdateVisible(){
        double offset=Scroll.VerticalOffset;
        var i=Nav.SelectedIndex;
        if(i==0)LiveHome();
        else if(i==1 && updateNodes!=null)updateNodes();
        else if(i!=5){Extra.Children.Clear();PaintLive(i);Scroll.ScrollToVerticalOffset(offset);}
        LiveFooter();
    }
    void LiveFooter(){
        if(fixtureOnly){Footer.Text="合成验证  ·  仅模拟只读界面，没有读取本机网络或进程。";return;}
        Footer.Text=latest==null?"仅查看本机状态，不会修改代理。":
            !latest.Ok?latest.Issue:
            $"只读观测   ·   {latest.Sampled:HH:mm:ss} 采样   ·   "+(latest.Missed?"采样有中断，已跳过缺失区间":"仅统计经 Mihomo 处理的连接，应用归属含推测");
    }
    void PaintLive(int index)
    {
        updateNodes=null;
        Heading.Text=index switch{0=>"网络总览",1=>"节点",2=>"应用连接",3=>"游戏",4=>"本机状态",_=>"设置"};
        Extra.Visibility=Visibility.Visible;
        LiveFooter();
        switch(index){
            case 0: Dashboard.Visibility=Visibility.Visible;LiveHome();break;
            case 1: LiveNodes();break;
            case 2: LiveApps(false);break;
            case 3: LiveApps(true);break;
            case 4: LiveDevices();break;
            case 5: Settings();break;
        }
    }
    void LiveHome()
    {
        var view=latest?.Snapshot;
        var t=latest?.Traffic;
        bool ok=view!=null;
        HeroHint.Text=ok?$"真实只读观测    ·    Mihomo {latest!.Version}":"仅查看，现有连接保持不变";
        HeroDot.Fill=BrushOf(ok?"#8DE3CF":"#FFCD86");
        HeroTitle.Text=ok?(latest!.Mixed?"代理运行中":"代理监听待确认"):latest==null?"正在核对本机服务":"暂时无法读取";
        HeroInfo.Text=ok?(latest!.Mixed?"连接由现有客户端管理，停止观测不会断网。":"未确认代理端口，请在原客户端检查监听状态。"):
            latest?.Issue??"确认服务身份后，显示本机代理处理的连接。";
        PowerText.Text="停止观测";AutomationProperties.SetName(Power,"停止观测，保持网络连接");
        string Pick(string name){
            var path=view?.Groups.FirstOrDefault(g=>g.Name==name)?.Selected;
            return path?.Split(" → ")[^1]??"—";
        }
        NodeName.Text=Pick("通用组");Region.Text=Pick("专用组");Ping.Text=ok?view!.Counts.Total+" 条":"—";
        SelectNode.Content="全部节点  ›";
        var series=samples;
        var peak=series.Count==0?default:series.MaxBy(row=>Math.Max(row.Down??0,row.Up??0));
        var span=series.Count>1?(series[^1].StampMs-series[0].StampMs)/1000d:0;
        TrafficHint.Text=ok?$"近 {span:0} 秒   ·   按实际时间   ·   峰值 "+LiveSample.Rate(t?.DownRate==null?null:Math.Max(peak.Down??0,peak.Up??0)):"等待有效读数";
        NodeLabel.Text=ok?$"通用线路 · {latest?.GroupsAt:HH:mm:ss}":"通用线路";
        AreaLabel.Text=ok?$"AI 专用 · {latest?.GroupsAt:HH:mm:ss}":"AI 专用线路";
        AreaLabel.ToolTip="AI 专用线路最近选中";
        PingLabel.Text=ok?$"连接 · {latest?.Sampled:HH:mm:ss}":"已有连接";
        string[] labels=["下载","上传","本次下载","本次上传"];
        string[] values=[LiveSample.Rate(t?.DownRate),LiveSample.Rate(t?.UpRate),
            t==null?"—":LiveSample.Amount(t.DownBytes),t==null?"—":LiveSample.Amount(t.UpBytes)];
        Trend.SetData(series,dark);
        var order=new[]{apps[0],apps[4],apps[1],apps[2]};
        int[] appCounts=order.Select(a=>view?.Apps.Where(x=>a.Label=="Steam"?x.App.StartsWith("Steam ",StringComparison.Ordinal):x.App==a.Label).Sum(x=>x.Count)??0).ToArray();
        if(homeReady){
            for(int i=0;i<4;i++){
                rateLabels[i].Text=values[i];
                appLabels[i].Text=!ok?"未知":appCounts[i]>0?appCounts[i]+" 条可见":"未观测到";
                appLabels[i].SetResourceReference(TextBlock.ForegroundProperty,appCounts[i]>0?"Green":"Note");
            }
            return;
        }
        rateLabels.Clear();appLabels.Clear();Usage.Children.Clear();
        for(int i=0;i<4;i++){
            var p=new StackPanel();
            var label=Small((i==0?"●  ":i==1?"●  ":"")+labels[i]);
            if(i<2)label.Foreground=BrushOf(i==0?(dark?"#5ADFC4":"#067B6C"):(dark?"#FFB65C":"#A34F08"));
            p.Children.Add(label);
            var number=Bold(values[i],21);rateLabels.Add(number);
            var vb=new Viewbox{StretchDirection=StretchDirection.DownOnly,Stretch=Stretch.Uniform,HorizontalAlignment=HorizontalAlignment.Left,Height=31,Child=number};
            p.Children.Add(vb);Usage.Children.Add(p);
        }
        Favorites.Children.Clear();
        foreach(var a in order){
            int n=appCounts[appLabels.Count];
            var text=new StackPanel();
            text.Children.Add(Bold(a.Label,14));
            var state=Small(!ok?"未知":n>0?n+" 条可见":"未观测到");
            appLabels.Add(state);
            if(n>0)state.SetResourceReference(TextBlock.ForegroundProperty,"Green");
            text.Children.Add(state);
            var p=new StackPanel{Orientation=Orientation.Horizontal};
            p.Children.Add(AppIcon(a.Label,a.Glyph,a.Color));
            p.Children.Add(text);
            var btn=new Button{Content=p,Padding=new Thickness(0),BorderBrush=Brushes.Transparent,Background=Brushes.Transparent,
                HorizontalAlignment=HorizontalAlignment.Left,ToolTip="查看各应用的连接和判断依据"};
            btn.Click+=(_,_)=>Nav.SelectedIndex=2;
            Favorites.Children.Add(btn);
        }
        Shortcuts.Children.Clear();
        Quick(Shortcuts,"本机状态",()=>Nav.SelectedIndex=4);
        Quick(Shortcuts,"游戏连接",()=>Nav.SelectedIndex=3);
        Quick(Shortcuts,"分流对照",()=>Nav.SelectedIndex=2);
        homeReady=true;
    }
    [System.Runtime.InteropServices.DllImport("shell32.dll",EntryPoint="ExtractIconExW",CharSet=System.Runtime.InteropServices.CharSet.Unicode)]
    static extern uint IconCount(string path,int index,IntPtr large,IntPtr small,uint count);
    FrameworkElement AppIcon(string app,string glyph,string color)
    {
        string name=app.StartsWith("Steam",StringComparison.Ordinal)?"steam":app;
        if(!localIcons.TryGetValue(name,out var bitmap)){
            if(!fixtureOnly && name is ("ChatGPT" or "Codex" or "steam")){
                try{
                    foreach(var proc in Process.GetProcessesByName(name)){
                        using(proc){
                            if(bitmap!=null)continue;
                            var file=proc.MainModule?.FileName;
                            if(file==null || !System.IO.Path.IsPathFullyQualified(file) || file.StartsWith(@"\\",StringComparison.Ordinal) ||
                                new DriveInfo(System.IO.Path.GetPathRoot(file)!).DriveType!=DriveType.Fixed ||
                                !System.IO.Path.GetFileName(file).Equals(name+".exe",StringComparison.OrdinalIgnoreCase))continue;
                            if(IconCount(file,-1,IntPtr.Zero,IntPtr.Zero,0)<1)continue;
                            using var ic=System.Drawing.Icon.ExtractAssociatedIcon(file);
                            if(ic==null)continue;
                            var icon=System.Windows.Interop.Imaging.CreateBitmapSourceFromHIcon(ic.Handle,Int32Rect.Empty,BitmapSizeOptions.FromWidthAndHeight(32,32));
                            icon.Freeze();bitmap=icon;
                        }
                    }
                }catch(Exception){bitmap=null;}
            }
            localIcons[name]=bitmap;
        }
        if(bitmap==null)return Tile(glyph,color,35);
        return new Border{Background=Brushes.White,CornerRadius=new CornerRadius(9),Width=35,Height=35,
            Margin=new Thickness(0,0,12,0),VerticalAlignment=VerticalAlignment.Center,Child=new Image{Source=bitmap,Width=29,Height=29}};
    }
}
