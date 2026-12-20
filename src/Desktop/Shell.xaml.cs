using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using DshProxy.Core;
using DshProxy.Runtime;
using Forms=System.Windows.Forms;

namespace DshProxy.Desktop;

public partial class Shell : Window
{
    readonly Policy policy=Samples.Load();
    readonly Router router;
    readonly Timeline sample=Samples.Example();
    readonly List<string> history=[];
    readonly string[] headings=["首页","节点","分流","游戏","设备","设置"];
    Forms.NotifyIcon? tray;
    Mode mode;
    Entry client;
    Failure failure;
    bool dark;
    double scale=1;
    string local="未读取本机状态";
    string drill="尚未演练。生产版本和缓存未知。";
    Upstreams nodes=new([new("模拟主节点",true,true,true),new("模拟备用",true,true,true),new("模拟过期证书",true,true,false)]);
    Sharing share=new(false,"phone","home","wifi");
    const string Hint="模拟输入   /   无外部探测   /   不写系统设置";
    public Shell()
    {
        InitializeComponent();
        link.Changed+=PersonalChanged;
        link.CoexistenceChanged+=RefreshCoexistence;
        Closing+=ExitPersonal;
        router=new(policy);
        BuildNav();
        SizeChanged+=(_,_)=>Adapt();
        Nav.SelectedIndex=0;
        Target.TextChanged+=(_,_)=>Refresh();
        StateChanged+=(_,_)=>Wake();
        IsVisibleChanged+=(_,_)=>Wake();
        Closed+=(_,_)=>{FinishCost();watchStop?.Cancel();watchStop=null;if(tray!=null){tray.Visible=false;tray.ContextMenuStrip?.Dispose();tray.Dispose();}};
    }
    public void EnableTray(bool visible=true)
    {
        var menu=new Forms.ContextMenuStrip();
        menu.Items.Add("打开 DshProxy",null,(_,_)=>Restore());
        disconnectItem=menu.Items.Add("断开我的代理",null,async (_,_)=>await StopSession());
        disconnectItem.Enabled=false;
        menu.Items.Add("退出 DshProxy",null,(_,_)=>Close());
        tray=new Forms.NotifyIcon{
            Icon=System.Drawing.Icon.ExtractAssociatedIcon(Environment.ProcessPath!) ?? System.Drawing.SystemIcons.Application,
            Text="DshProxy · 离线预览",ContextMenuStrip=menu,Visible=visible};
        tray.DoubleClick+=(_,_)=>Restore();
    }
    void Restore(){Show();WindowState=WindowState.Normal;Activate();}
    void ToTray(object sender,RoutedEventArgs e){if(tray!=null)Hide();}
    void Hotkey(object sender,KeyEventArgs e)
    {
        if(live && (e.Key==Key.L||e.Key==Key.C))return;
        if(Keyboard.Modifiers==ModifierKeys.Control && e.Key==Key.L)
        { if(!professional)return;OpenTool(0);Target.Focus();Target.SelectAll();e.Handled=true; }
        if(Keyboard.Modifiers==(ModifierKeys.Control|ModifierKeys.Shift) && e.Key==Key.C)
        { if(!professional)return;Copy(this,new RoutedEventArgs());e.Handled=true; }
        if(Keyboard.Modifiers==ModifierKeys.Control && e.Key>=Key.D1 && e.Key<=Key.D6)
        { Nav.SelectedIndex=e.Key-Key.D1;e.Handled=true; }
    }

    void Copy(object sender,RoutedEventArgs e)
    {
        try
        {
            var d=router.Explain(Samples.Resolve(Target.Text),client,mode,failure);
            Clipboard.SetText($"DshProxy V2 本地预览\n规则 {d.Id} · {d.Entry} · {d.Mode} · {d.Result}\n"+
                $"未部署，真实出口未知\n{local}\n{sample.Export()}");
            Footer.Text="已复制脱敏诊断，未包含输入、路径或节点信息";
        }
        catch(System.Runtime.InteropServices.COMException){Footer.Text="剪贴板忙，请稍后再试";}
    }
    void Observe(object sender,RoutedEventArgs e)
    {
        local=LocalObservation.Read();
        SnapshotBox.Visibility=Visibility.Visible;
        SnapshotText.Text=local;
        Scroll.ScrollToTop();
        Footer.Text="已读取本机接口概况，没有发起目标请求";
    }
    void GoRecovery(object sender,RoutedEventArgs e)=>OpenTool(5);
    void CycleClient(object sender,RoutedEventArgs e){client=(Entry)(((int)client+1)%3);Refresh();}
    void CycleMode(object sender,RoutedEventArgs e){mode=mode==Mode.Compatible?Mode.Strict:Mode.Compatible;Refresh();}
    void CycleFault(object sender,RoutedEventArgs e){failure=(Failure)(((int)failure+1)%3);Refresh();}
    void Run(object sender,RoutedEventArgs e)
    {
        var d=Refresh();
        if(history.Count==40)history.RemoveAt(0);
        history.Add($"#{d.Id}    {d.Entry}    {d.Mode}    {d.Display}");
        Footer.Text="本次解释已加入内存诊断，关闭后清空";
    }
    Decision Refresh()
    {
        var input=Samples.Resolve(Target.Text);
        var d=router.Explain(input,client,mode,failure);
        var other=router.Explain(input,client,mode==Mode.Compatible?Mode.Strict:Mode.Compatible,failure);
        ClientButton.Content=(client switch{Entry.Desktop=>"桌面 PAC",Entry.Phone=>"手机 PAC",_=>"显式代理"})+"   ↻";
        ModeButton.Content=(mode==Mode.Compatible?"兼容模式":"严格模式")+"   ↻";
        FaultButton.Content=(failure switch{Failure.None=>"无模拟故障",Failure.Local=>"本机代理不可达",_=>"上游失效"})+"   ↻";
        Service.Text=d.Service;
        DecisionNote.Text=$"{d.Confidence}  ·  {d.Reason}";
        RuleBadge.Text=$"{d.Id}    /    优先级 {d.Priority}";
        PacLine.Text=d.ClientChain;
        KernelLabel.Text=d.Pac==Pac.D || failure==Failure.Local ? "02   若进入内核" : "02   内核策略";
        KernelLine.Text=d.KernelChain;
        ResultLine.Text=d.Display;
        Version.Text=$"候选版本    {d.Version}";
        Remedy.Text=d.Input==HostKind.Invalid?"无法识别目标。请输入主机名或 IP，去掉网址开头和路径后重试。":
            d.Result==Outcome.Blocked?"这次模拟连接无法继续。可清除模拟故障，或切换到可用的受信节点。":
            d.Result==Outcome.Unknown?"没有足够证据确认线路。请在实机验收时检查解析和实际连接。":
            failure!=Failure.None && d.Result==Outcome.Direct && d.Core!=Route.Direct?"此时可能直接访问网站。如需固定出口，请查看严格模式。":"";
        Remedy.Visibility=Remedy.Text.Length==0?Visibility.Collapsed:Visibility.Visible;
        var rule=policy.Match(Host.Parse(input));
        Trace.Text=$"输入类别  {d.Input}    证据  {d.Evidence}    置信  {d.Confidence}\n"+
            $"规则 {d.Id}    优先级 {d.Priority}    {(rule.Domains.Length==0?"内置分支":rule.Exact?"完整域名":"域名或子域")}\n"+
            $"配置目标  {(rule.Domains.Length==0?"无":string.Join("  ",rule.Domains))}\n"+
            $"入口 {d.Entry}    动作 {d.Pac}    内核 {d.Core}    允许组内直连回退 {(d.CanFallback?"是":"否")}\n"+
            $"候选版本 {d.Version}    实际客户端缓存未知。";
        Delta.Text=d.Pac==other.Pac && d.CanFallback==other.CanFallback ? "兼容和严格模式在此目标上的回退设置一致。" :
            (mode==Mode.Compatible ? "严格模式" : "兼容模式")+$"下，PAC 为「{other.ClientChain}」，内核为「{other.KernelChain}」。";
        Footer.Text=Hint;
        return d;
    }
    void Navigate(object sender,SelectionChangedEventArgs e)
    {
        if(Nav.SelectedIndex<0)return;
        inTools=false;
        PaintPage();
    }
    StackPanel Card(string title,string text)
    {
        var panel=new StackPanel();
        panel.Children.Add(new TextBlock{Text=title,Style=(Style)FindResource("Title")});
        panel.Children.Add(new TextBlock{Text=text,Style=(Style)FindResource("Sub"),Margin=new Thickness(0,10,0,0),LineHeight=25});
        Extra.Children.Add(new Border{Style=(Style)FindResource("Card"),Child=panel});
        return panel;
    }
    Button Add(StackPanel card,string label,Action action)
    {
        var buttons=card.Children.OfType<WrapPanel>().FirstOrDefault();
        if(buttons==null){buttons=new WrapPanel();card.Children.Add(buttons);}
        var b=new Button{Content=label,Margin=new Thickness(0,12,10,0)};
        b.Click+=(_,_)=>action();
        buttons.Children.Add(b);
        return b;
    }
    void Explain(string target){Target.Text=target;OpenTool(0);}
    void Rules()
    {
        var card=Card($"静态策略    /    {policy.Rules.Length} 组",
            "输入域名片段、业务或规则 ID 查找。点击规则可将首个样本带回解释页。PAC 中 P 为仅代理，F 为代理可回退，D 为绕过。");
        var box=new TextBox{Margin=new Thickness(0,12,0,0),MaxLength=120};
        System.Windows.Automation.AutomationProperties.SetName(box,"筛选规则");
        card.Children.Add(box);
        var list=new StackPanel();
        Extra.Children.Add(list);
        void Filter()
        {
            list.Children.Clear();
            foreach(var r in policy.Rules.Where(r=>(r.Id+r.Service+string.Join(" ",r.Domains)).Contains(box.Text,StringComparison.OrdinalIgnoreCase)))
            {
                var b=new Button{Content=new TextBlock{Text=$"{r.Priority:D3}     {r.Id}   ·   {r.Service}       桌面 {r.Desktop}   手机 {r.Phone}    /    {r.Core}\n{string.Join("    ",r.Domains)}",
                    Width=Math.Max(350, Math.Min(760,(Root.ActualWidth>0 ? Root.ActualWidth : 960)-335)),LineHeight=23},Margin=new Thickness(0,0,0,7)};
                b.Click+=(_,_)=>Explain(r.Domains[0]);
                list.Children.Add(b);
            }
            if(list.Children.Count==0)list.Children.Add(new TextBlock{Text="没有匹配的规则"});
        }
        box.TextChanged+=(_,_)=>Filter();
        Filter();
    }
    void Nodes()
    {
        var panel=Card("候选组 · 合成演练","不含真实节点，未启动测速或自动切换。当前模拟选择为 "+(nodes.Selected??"未选择")+"。");
        foreach (var n in nodes.Members)
        {
            var b=Add(panel,n.Name+(n.Allowed?"":" · 禁用"),()=>{nodes=nodes.Select(n.Name,n.Name);PaintPage();});
            b.IsEnabled=n.Allowed;
        }
        Card("选择条件","仅允许目标组内身份、服务名和有效期均通过的候选。变更后需核对回读。AI 组无可信上游时阻断。");
    }
    void Phone()
    {
        var device=new Device("phone","home","wifi",true,true,true);
        string Verdict(Device d)=>share.Allows(d)?"模拟允许":"拒绝";
        var p=Card("单设备共享 · 模拟","真实共享关闭。仅使用虚构的设备与专用网络。手机须支持认证，地址变化或网络切换后需要重新核验。");
        Add(p,share.Enabled?"撤销模拟授权":"模拟授权一台设备",()=>{share=share with{Enabled=!share.Enabled};PaintPage();});
        Card("授权结果",$"目标设备    {Verdict(device)}\n同网其他设备    {Verdict(device with{Id="other"})}\n公共网络    {Verdict(device with{Private=false})}\n不支持认证    {Verdict(device with{CanAuthenticate=false})}");
        Card("独立 PAC","手机不接收桌面会话或控制器信息。预览未创建监听、防火墙规则或真实配对。");
    }
    void Recovery()
    {
        var p=Card("静态策略发布与回滚","演练只写入程序下的独立 rehearsals 目录。内核、PAC 与通知回执均模拟。将验证丢回执补偿、提交中断与重新启动后的恢复。");
        var button=Add(p,"执行离线演练",()=>{});
        var output=Card("最近一次演练",drill);
        var line=(TextBlock)output.Children[1];
        button.Click+=async (_,_)=>{
            button.IsEnabled=false;
            line.Text="正在生成并执行两份 PAC，核对快照…";
            try{drill=await Task.Run(()=>Drill.Run(policy));}
            catch(Exception ex){drill="演练停止，未改动系统。"+ex.GetType().Name;}
            line.Text=drill;
            button.IsEnabled=true;
        };
    }
    void Theme(bool value)
    {
        dark=value;ThemeButton.Content=Glyph(value?"sun":"moon");
        string[] keys=["Back","Panel","Tint","Ink","Note","Line","Green","Amber"];
        string[] colors=dark?["#111B27","#192737","#123E3D","#ECF2FA","#ACBED0","#304356","#69DDC3","#FFC568"]:
            ["#F3F6FA","#FFFFFF","#E6F3EF","#16263A","#526578","#DAE3EC","#086854","#915500"];
        for(int i=0;i<keys.Length;i++) Application.Current.Resources[keys[i]]=new SolidColorBrush((Color)ColorConverter.ConvertFromString(colors[i]));
        PaintPage();
    }
    }
