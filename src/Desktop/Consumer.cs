using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Shapes;
using System.Windows.Automation;
using DshProxy.Core;
using DshProxy.Runtime;
using Path=System.Windows.Shapes.Path;

namespace DshProxy.Desktop;

public sealed class Orbit : FrameworkElement
{
    static SolidColorBrush Paint(string hex)=>new((Color)ColorConverter.ConvertFromString(hex));
    protected override void OnRender(DrawingContext dc)
    {
        var w=ActualWidth; var h=ActualHeight;
        dc.PushClip(new RectangleGeometry(new Rect(0,0,w,h),16,16));
        var cx=w-150; var cy=h*.73;
        dc.PushTransform(new RotateTransform(-23,cx,cy));
        for(int i=0;i<10;i++)
        {
            var pen=new Pen(Paint(i%3==0?"#337BE6D0":"#1B89DFC7"),.95);
            dc.DrawEllipse(null,pen,new Point(cx,cy),155+i*17,54+i*12);
        }
        dc.Pop();
        for(int k=0;k<3;k++)
        {
            var pen=new Pen(Paint(k==1?"#4293E2C5":"#21A0E2E8"),1.05);
            var p=new StreamGeometry();
            using(var g=p.Open()){
                g.BeginFigure(new Point(w-560,h+45),false,false);
                g.BezierTo(new Point(w-384,h+20-k*75),new Point(w-179,-50+k*32),new Point(w+80,68+k*40),true,false);
            }
            dc.DrawGeometry(null,pen,p);
        }
        foreach(var (x,y,r) in new[]{(295,50,3),(211,132,3.2),(48,34,2.2),(354,145,2.7),(134,20,1.6),(23,125,3.0)})
        {
            if(w-x<w*.4)continue;
            dc.DrawEllipse(Paint("#2490FFD7"),null,new Point(w-x,y),r*2.6,r*2.6);
            dc.DrawEllipse(Paint("#ABC4FFE4"),null,new Point(w-x,y),r,r);
        }
        dc.Pop();
    }
}

public partial class Shell
{
    enum Experience { Preview, Demonstration, Live }
    Experience experience;
    bool live=>experience==Experience.Live;
    bool demo=>experience==Experience.Demonstration;
    bool connected;
    bool professional;
    bool inTools;
    int tool;
    int node;
    int game=-1;
    Action? notification;
    readonly Dictionary<string,int> preferences=[];
    readonly (string Name, string Area, int Ping)[] options=[("东京 01","日本",38),("香港 02","中国香港",25),("狮城 03","新加坡",64)];
    static readonly (string Label,string Glyph,string Color,string Target,string Description)[] apps=[
        ("ChatGPT","chat","#087763","chatgpt.com","使用专用线路。没有可用线路时会停止连接，避免意外直连。"),
        ("Steam","pad","#235789","store.steampowered.com","商店、社区和市场优先使用代理。游戏下载可以单独分流。"),
        ("哔哩哔哩","tv","#A72F61","www.bilibili.com","网页和视频优先使用本地网络。"),
        ("战争雷霆","plane","#A25E21","warthunder.com","游戏连接优先使用本地网络。打开加速器不会更改商店线路。"),
        ("Codex","code","#5753B0","api.openai.com","与 ChatGPT 共用专用线路，不自动改为直连。"),
        ("大师决斗","cards","#6F52AB","yugioh-masterduel.konami.net","优先使用游戏加速器或本地网络。")
    ];
    static readonly (GameId Id,string Name,string Glyph,string Color,string Info)[] games=[
        (GameId.WarThunder,"战争雷霆","plane","#A25E21","优先让游戏加速，Steam 商店和市场保持原有线路。"),
        (GameId.MasterDuel,"游戏王 大师决斗","cards","#7050AE","优先使用加速器或本地网络，避免经过通用代理。"),
        (GameId.Horizon,"极限竞速 地平线 6","car","#B6356B","不影响其他应用的连接方式。"),
        (GameId.Tarkov,"逃离塔科夫","target","#40755F","只关注本局游戏连接。"),
        (GameId.RainbowSix,"彩虹六号","shield","#215B8B","保留反作弊资源的独立下载方式。"),
        (GameId.Kards,"KARDS","star","#936A29","游戏结束后撤销本次选择。"),
        (GameId.Limbus,"边狱巴士","wheel","#8E4A4A","更新资源和游戏连接单独处理。")
    ];
    static readonly Dictionary<string,string> iconPaths=new()
    {
        ["home"]="M3,11 L12,3 21,11 M5,10 L5,21 10,21 10,15 14,15 14,21 19,21 19,10",
        ["world"]="M12,2 A10,10 0 1 0 12,22 A10,10 0 1 0 12,2 M2,12 L22,12 M12,2 C6,7 6,17 12,22 C18,17 18,7 12,2",
        ["split"]="M4,20 L4,16 Q4,12 9,12 L15,12 Q19,12 19,7 L19,3 M15,7 L19,3 23,7 M4,12 L4,3 M1,6 L4,3 8,7",
        ["pad"]="M8,6 L16,6 C20,6 21,10 22,17 Q22,22 17,18 L15,16 9,16 7,18 Q2,22 2,17 C3,10 4,6 8,6 M6,11 L10,11 M8,9 L8,13 M15,12 L15.3,12 M18,10 L18.3,10",
        ["devices"]="M12,17 L3,17 3,4 20,4 20,7 M7,20 L11,20 M14,10 L22,10 22,21 14,21 Z M17,18 L19,18",
        ["settings"]="M5,2 L5,13 M5,18 L5,22 M12,2 L12,5 M12,10 L12,22 M19,2 L19,13 M19,18 L19,22 M2.5,13 L7.5,13 7.5,18 2.5,18 Z M9.5,5 L14.5,5 14.5,10 9.5,10 Z M16.5,13 L21.5,13 21.5,18 16.5,18 Z",
        ["moon"]="M20,16 A9,9 0 0 1 8,4 A9.4,9.4 0 1 0 20,16 Z",
        ["sun"]="M12,7 A5,5 0 1 0 12,17 A5,5 0 1 0 12,7 M12,1 L12,3 M12,21 L12,23 M1,12 L3,12 M21,12 L23,12 M4,4 L6,6 M18,18 L20,20 M4,20 L6,18 M18,6 L20,4",
        ["chat"]="M12,3 A9,8 0 1 1 7,18 L3,20 4,15 A9,8 0 0 1 12,3 M8,10 L16,10 M8,13 L13,13",
        ["tv"]="M3,7 L21,7 21,20 3,20 Z M8,12 L8,15 M16,12 L16,15 M8,3 L12,7 16,3",
        ["code"]="M7,6 L2,12 7,18 M17,6 L22,12 17,18 M14,4 L10,20",
        ["plane"]="M13,3 Q12,1 11,3 L10,9 2,14 2,16 10,14 10,18 7,20 7,22 12,21 17,22 17,20 14,18 14,14 22,16 22,14 14,9 Z",
        ["cards"]="M3,6 L14,2 20,17 9,21 Z M6,5 L5,3 M18,3 L22,14 M9,11 L11,8 14,11 12,14 Z",
        ["car"]="M3,12 L6,6 18,6 21,12 21,19 18,19 18,17 6,17 6,19 3,19 Z M4,11 L20,11 M6,14 L8,14 M16,14 L18,14",
        ["target"]="M12,4 A8,8 0 1 0 12,20 A8,8 0 1 0 12,4 M12,1 L12,7 M12,17 L12,23 M1,12 L7,12 M17,12 L23,12 M12,11 L12,13",
        ["shield"]="M12,2 L21,6 20,14 Q18,19 12,22 Q6,19 4,14 L3,6 Z M8,12 L11,15 16,9",
        ["star"]="M12,2 L15,9 22,9 17,14 19,21 12,17 5,21 7,14 2,9 9,9 Z",
        ["wheel"]="M12,3 A9,9 0 1 0 12,21 A9,9 0 1 0 12,3 M12,9 A3,3 0 1 0 12,15 A3,3 0 1 0 12,9 M4,8 L9,11 M20,8 L15,11 M12,15 L12,21",
        ["down"]="M12,3 L12,20 M5,13 L12,20 19,13",
        ["up"]="M12,21 L12,4 M5,11 L12,4 19,11",
        ["calendar"]="M3,5 L21,5 21,21 3,21 Z M7,3 L7,7 M17,3 L17,7 M3,10 L21,10",
        ["chart"]="M4,20 L4,13 M10,20 L10,5 M16,20 L16,9 M22,20 L22,2"
    };
    static Brush BrushOf(string hex)=>new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex));
    static FrameworkElement Glyph(string key,int size=20,bool white=false)
    {
        var p=new Path{Data=Geometry.Parse(iconPaths[key]),StrokeThickness=1.85,StrokeLineJoin=PenLineJoin.Round,
            StrokeStartLineCap=PenLineCap.Round,StrokeEndLineCap=PenLineCap.Round,Width=24,Height=24};
        if(white)p.Stroke=Brushes.White;else p.SetResourceReference(Shape.StrokeProperty,"Green");
        return new Viewbox{Width=size,Height=size,Child=p,VerticalAlignment=VerticalAlignment.Center};
    }
    static Border Tile(string glyph,string color,int size=38)=>new(){
        Background=BrushOf(color),CornerRadius=new CornerRadius(size*.29),Width=size,Height=size,
        Child=Glyph(glyph,(int)(size*.62),true),Margin=new Thickness(0,0,12,0),VerticalAlignment=VerticalAlignment.Center};
    TextBlock Small(string s)=>new(){Text=s,Style=(Style)FindResource("Sub")};
    static TextBlock Bold(string s,int size=15)=>new(){Text=s,FontSize=size,FontWeight=FontWeights.DemiBold};
    void BuildNav()
    {
        string[] icons=["home","world","split","pad","devices","settings"];
        for(int i=0;i<headings.Length;i++){
            var row=new StackPanel{Orientation=Orientation.Horizontal};
            row.Children.Add(Glyph(icons[i],21));
            row.Children.Add(new TextBlock{Text=headings[i],Margin=new Thickness(14,0,0,0)});
            var item=new ListBoxItem{Content=row,Padding=new Thickness(15,12,10,12),Margin=new Thickness(0,2,0,3)};
            AutomationProperties.SetName(item,headings[i]);
            Nav.Items.Add(item);
        }
        ThemeButton.Content=Glyph("moon");
        RegionIcon.Content=Glyph("world",24);
    }
    void MainView()
    {
        var on=demo && connected;
        HeroHint.Text=demo?"演示数据  ·  不影响实际网络":"当前网络保持原样";
        HeroTitle.Text=demo?(on?"已连接":"已断开"):"未接管网络";
        HeroInfo.Text=demo?(on?"你正在体验模拟连接，可随时切换节点或断开。":"演示连接已断开，点击右侧按钮重新体验。"):
            "正在预览，实际连接由现有软件管理。";
        PowerText.Text=on?"断开":"连接";
        AutomationProperties.SetName(Power,demo?"演示"+PowerText.Text:"了解连接演示");
        NodeName.Text=demo?options[node].Name:"尚未选择";
        Ping.Text=on?options[node].Ping+" ms":"—";
        Region.Text=demo?options[node].Area:"—";
        SelectNode.Content=demo?"切换节点  ›":"选择节点  ›";
        TrafficHint.Text=demo?"静态演示数据":"未读取真实流量";
        Usage.Children.Clear();
        string[] labels=["实时下载","实时上传","今日流量","本月流量"];
        string[] glyphs=["down","up","calendar","chart"];
        string[] values=[on?"12.68":"0",on?"1.24":"0","2.86","38.42"];
        for(int i=0;i<4;i++)
        {
            var column=new StackPanel();
            var title=new StackPanel{Orientation=Orientation.Horizontal};
            title.Children.Add(Glyph(glyphs[i],17));
            var label=Small(labels[i]); label.Margin=new Thickness(6,0,0,0);title.Children.Add(label);
            column.Children.Add(title);
            var number=new TextBlock{FontSize=23,FontWeight=FontWeights.DemiBold,Margin=new Thickness(0,5,0,0)};
            number.Inlines.Add(new System.Windows.Documents.Run(demo?values[i]:"—"));
            var unit=new System.Windows.Documents.Run(i<2?"  MB/s":"  GB"){FontSize=13,FontWeight=FontWeights.Normal};
            unit.SetResourceReference(System.Windows.Documents.TextElement.ForegroundProperty,"Note");
            number.Inlines.Add(unit);
            column.Children.Add(number);
            Usage.Children.Add(column);
        }
        Favorites.Children.Clear();
        foreach(var a in apps.Take(4))
        {
            var app=new StackPanel{Orientation=Orientation.Horizontal};
            app.Children.Add(Tile(a.Glyph,a.Color,35));
            var column=new StackPanel();
            column.Children.Add(Bold(a.Label,14));
            app.Margin=new Thickness(0,3,0,3);
            string state=demo?(on?(a.Glyph switch{"plane"=>game==0?"模拟加速中":"未在游戏中",
                "tv"=>preferences.GetValueOrDefault(a.Label)==0?"本地网络":"智能分流",
                "pad" when preferences.GetValueOrDefault(a.Label)==1=>"仅用代理",_=>"已连接"}):"已断开"):"未检测";
            var tag=Small(state); tag.Margin=new Thickness(0,3,0,0);
            if(on)tag.SetResourceReference(TextBlock.ForegroundProperty,"Green");
            column.Children.Add(tag);app.Children.Add(column);
            var item=new Button{Content=app,Padding=new Thickness(0),Background=Brushes.Transparent,BorderBrush=Brushes.Transparent,
                HorizontalAlignment=HorizontalAlignment.Left,ToolTip="查看 "+a.Label+" 的连接方式"};
            AutomationProperties.SetName(item,a.Label+" "+state);
            item.Click+=(_,_)=>Alert(a.Description,"管理分流",()=>Nav.SelectedIndex=2);
            Favorites.Children.Add(item);
        }
        Shortcuts.Children.Clear();
        Quick(Shortcuts,"游戏助手",()=>Nav.SelectedIndex=3);
        Quick(Shortcuts,"设备共享",()=>Nav.SelectedIndex=4);
        Quick(Shortcuts,"查看真实网络",()=>Change(Experience.Live));
    }
    Button Quick(Panel panel,string text,Action clicked,bool primary=false)
    {
        var b=new Button{Content=text,Margin=new Thickness(0,0,10,6)};
        if(primary){b.Style=(Style)FindResource("Primary"); b.Content=new TextBlock{Text=text,Foreground=Brushes.White};}
        b.Click+=(_,_)=>clicked();panel.Children.Add(b);return b;
    }
    void Alert(string message,string action,Action onAccept)
    {
        notification=onAccept;Notice.Text=message;
        NoticeAction.Content=action;NoticeBar.Visibility=Visibility.Visible;Scroll.ScrollToTop();
    }
    void AcceptNotice(object sender,RoutedEventArgs e){NoticeBar.Visibility=Visibility.Collapsed;notification?.Invoke();}
    void Offer(string text,Action next)=>Alert(text+"  开启演示后可以试用，不会改变实际网络。","开启演示",()=>{SetDemo(true);next();});
    void PowerClick(object sender,RoutedEventArgs e)
    {
        if(live){Change(Experience.Preview);return;}
        if(!demo){TogglePersonal();return;}
        connected=!connected;
        if(!connected)game=-1;
        PaintPage();
    }
    void NodesClick(object sender,RoutedEventArgs e)=>Nav.SelectedIndex=1;
    void SplitClick(object sender,RoutedEventArgs e)=>Nav.SelectedIndex=2;
    void ToggleDemo(object sender,RoutedEventArgs e)=>SetDemo(!demo);
    void SetDemo(bool value)=>Change(value?Experience.Demonstration:Experience.Preview);
    void ToggleTheme(object sender,RoutedEventArgs e)=>Theme(!dark);
    void CheckLocal()
    {
        var snapshot=LocalObservation.Capture();
        local=snapshot.Text;
        bool available=snapshot.HasActiveAdapter;
        Alert(available?"电脑检测到了网络连接。尚未联网测试，无法确认网站能否打开。":
            "未确认本机网络。网页可能无法打开，请检查 Wi-Fi 或网线后重试。","知道了",()=>{});
    }

    Grid Row(StackPanel panel,string glyph,string color,string title,string body,string action,Action click)
    {
        var row=new Grid{Margin=new Thickness(0,9,0,0)};
        row.ColumnDefinitions.Add(new ColumnDefinition{Width=GridLength.Auto});
        row.ColumnDefinitions.Add(new ColumnDefinition());
        row.ColumnDefinitions.Add(new ColumnDefinition{Width=GridLength.Auto});
        var icon=Tile(glyph,color,40);
        row.Children.Add(icon);
        var lines=new StackPanel{VerticalAlignment=VerticalAlignment.Center,Margin=new Thickness(2,0,10,0)};
        lines.Children.Add(Bold(title));lines.Children.Add(Small(body));
        Grid.SetColumn(lines,1);
        row.Children.Add(lines);
        var button=new Button{Content=action,VerticalAlignment=VerticalAlignment.Center,MinWidth=92};
        button.Click+=(_,_)=>click();
        AutomationProperties.SetName(button,title+" "+action);
        Grid.SetColumn(button,2);row.Children.Add(button);
        panel.Children.Add(new Border{Height=1,Margin=new Thickness(0,13,0,4),Background=(Brush)FindResource("Line")});
        panel.Children.Add(row);
        return row;
    }
    void ShowNodes()
    {
        if(!demo)
        {
            var p=Card("还没有接入节点","这里不会读取你正在使用的节点，也不会自动测速。可以先用示例节点体验切换。");
            Add(p,"查看演示节点",()=>SetDemo(true));
            Card("如何选择节点","优先选择距离较近、连接稳定的地区。如果某个地区不可用，试试其他节点。");
            return;
        }
        var panel=Card("选择一个地区","这里的节点和延迟都是演示数据，没有发起测速。");
        for(int i=0;i<options.Length;i++)
        {
            int n=i;
            var x=options[n];
            Row(panel,"world",i==node?"#087763":"#406389",x.Name,$"{x.Area}     ·     {x.Ping} ms   示例延迟",n==node?"已选择":"选择",()=>{
                node=n;PaintPage();
                Alert("已在演示中选择 "+x.Name+"。实际网络不变。","返回首页",()=>Nav.SelectedIndex=0);
            });
        }
        Row(panel,"shield","#856223","不可用线路","节点身份无法确认，已停止使用这条线路。请选择其他节点。","查看原因",()=>
            Alert("此演示节点的证书已过期，无法确认连接对象。请换一个可用节点。","知道了",()=>{}));
    }
    void ShowSplit()
    {
        var panel=Card("按应用选择连接方式",demo?"更改仅用于演示，退出演示后重置。":"这里显示建议的连接方式。预览不会改变应用的实际连接。");
        foreach(var app in apps)
        {
            string[] choices=app.Glyph switch {
                "chat" or "code"=>["专用线路"],
                "pad"=>["智能分流","仅用代理"],
                "plane" or "cards"=>["游戏优先","本地网络"],
                _=>["本地网络","智能分流"] };
            var pick=preferences.GetValueOrDefault(app.Label);
            void Change()
            {
                if(choices.Length==1){Alert(app.Description,"知道了",()=>{});return;}
                if(!demo){Offer("这项偏好只在演示时生效。",()=>{preferences[app.Label]=1;PaintPage();});return;}
                preferences[app.Label]=(pick+1)%choices.Length;
                PaintPage();
                Footer.Text="已更新 "+app.Label+" 的演示偏好，实际连接未改变。";
            }
            string detail=app.Glyph=="pad" && pick==1?"商店和市场在代理失败时停止连接，避免自动切换到直连。":app.Description;
            Row(panel,app.Glyph,app.Color,app.Label,detail,choices[pick]+(choices.Length>1?"  ↻":"  ›"),Change);
        }
        var extra=Card("想知道某个应用怎么连接？","选择应用查看详细连接路径。也可以在专业工具中模拟网络故障。");
        foreach(var app in apps)
            Add(extra,app.Label,()=>{
                client=Entry.Desktop;failure=Failure.None;
                mode=app.Glyph=="pad" && preferences.GetValueOrDefault(app.Label)==1 ? Mode.Strict : Mode.Compatible;
                Explain(app.Target);
            });
    }
    void ShowGames()
    {
        if(!demo&&link.Gateway is {} gate){
            Footer.Text=synthetic?"合成验证  ·  本机模拟程序与回环连接，不代表真实 UU 加速结果。":
                "我的代理正在使用  ·  共存状态自动更新，无需手动检查。";
            CoexistencePanel(gate);
            Card("哪些连接会经过代理？","仅限应用主动发起并通过本次认证的连接。AI、Steam 与普通应用保留各自的线路。游戏原生 TCP 和 UDP 不会被 V2 拉进代理。");
            Card("多开与新游戏","无需修改游戏名单。程序名只能作为线索，无法判断 UU 是否已接管。切换线路不会把老连接交给加速器。");
            return;
        }
        if(!demo)GamePanel(playback.Describe(),true);
        var panel=Card(demo?"游戏助手":"其他游戏演示",demo?"演示一次只选择一款游戏。不会启动游戏或加速器。":
            "下方仅作界面演示，切换模式将清空当前回放。");
        for(int i=0;i<games.Length;i++)
        {
            int n=i;
            var x=games[n];
            string status=!demo?"未检测":game==n?"模拟加速中":"未加速";
            Row(panel,x.Glyph,x.Color,x.Name+"   ·   "+status,x.Info,game==n?"停止演示":"模拟加速",()=>{
                if(!demo){Offer("将演示 "+x.Name+" 的加速状态。",()=>{game=n;PaintPage();});return;}
                if(!connected){Alert("演示连接已断开，游戏状态无法更新。请先恢复演示连接。","模拟连接",()=>{connected=true;PaintPage();});return;}
                game=game==n?-1:n;
                PaintPage();
            });
        }
    }
    void ShowDevices()
    {
        var panel=Card("手机共享",demo?"只在演示中配对一部手机，真实共享仍然关闭。":
            "共享已关闭。预览不会让其他设备使用这台电脑的网络。");
        if(!demo){Add(panel,"体验设备授权",()=>SetDemo(true));return;}
        Row(panel,"devices","#157563","我的手机",share.Enabled?"已在演示中允许，限当前家庭网络。":"尚未授权。",(share.Enabled?"取消授权":"允许使用"),()=>{
            share=share with{Enabled=!share.Enabled};PaintPage();
        });
        Row(panel,"shield","#385B83","其他设备","未获授权，无法使用此连接。","了解原因",()=>
            Alert("只允许你选择的手机和网络。换到公共网络后会停止共享，回到可信网络再重新确认。","知道了",()=>{}));
        Card("更换网络后无法使用？","手机需要支持身份验证。网络或手机地址变化后请重新确认设备，避免把连接分享给陌生人。");
    }
    void Settings()
    {
        var page=Card("外观","选择舒适的亮度和文字大小。设置只在当前窗口生效。");
        Row(page,dark?"moon":"sun","#3E6087","深色模式",dark?"适合光线较暗的环境。":"当前使用浅色外观。",dark?"切换浅色":"切换深色",()=>Theme(!dark));
        Row(page,"settings","#167A6A","界面缩放","支持 100%、115% 和 125%。",$"{scale:0%}   ↻",()=>{
            scale=scale switch{1=>1.15,1.15=>1.25,_=>1};
            Root.LayoutTransform=new ScaleTransform(scale,scale);Adapt();PaintPage();
        });
        if(live){var privacy=Card("只读观测","观测数据仅在内存中保存。退出观测后，编号、收藏和统计全部清空。模拟故障与专业演练在离线预览中提供。");Add(privacy,"退出观测",()=>Change(Experience.Preview));return;}
        if(!demo&&manager.Attached)AgentCard();
        var advanced=Card("专业模式","按需打开连接解释、详细规则、诊断日志和故障演练。不会获得真实网络的控制权限。");
        Add(advanced,professional?"关闭专业模式":"开启专业模式",()=>{
            professional=!professional;ProButton.Visibility=professional?Visibility.Visible:Visibility.Collapsed;PaintPage();
        });
        if(professional)Add(advanced,"进入专业工具",()=>OpenTool(0));
        var help=Card("使用帮助","收至托盘后，双击托盘图标可以还原窗口。关闭窗口即退出。");
        Add(help,"键盘快捷键",()=>Alert("Ctrl + 1 至 6 切换页面。专业模式下，Ctrl + L 解释连接，Ctrl + Shift + C 复制脱敏诊断。","知道了",()=>{}));
        Add(help,"关于 DshProxy",()=>Alert($"DshProxy V2 · {ProductVersion}。仅供设置了代理的应用使用，不会开机自启，不上传诊断。","知道了",()=>{}));
    }
    void ProClick(object sender,RoutedEventArgs e)=>OpenTool(tool);
    void OpenTool(int selected)
    {
        if(live)return;
        professional=true;inTools=true;tool=selected;
        ProButton.Visibility=Visibility.Visible;Nav.SelectedIndex=-1;
        PaintPage();
    }
    void Advanced()
    {
        Heading.Text="专业工具";
        string[] names=["连接解释","规则预览","节点校验","UU 回放","设备边界","发布与恢复","诊断日志"];
        ProTabs.Children.Clear();
        for(int i=0;i<names.Length;i++){
            int current=i;
            Quick(ProTabs,names[i],()=>OpenTool(current),tool==i);
        }
        switch(tool){
            case 0: Home.Visibility=Visibility.Visible;Refresh();break;
            case 1: Rules();break;
            case 2: Nodes();break;
            case 3:
                Card("加速证据与会话","单一进程、驱动、DNS、TCP 或纯 UDP 都不足以确认加速。已验证的候选需同时匹配游戏、会话、IP 及端口，切换时撤销，超时 5 秒。动态发布关闭。");
                var replay=Card("合成回放",new Replay().Run());
                Add(replay,"解释战雷",()=>Explain("warthunder.com"));
                Add(replay,"解释大师决斗",()=>Explain("yugioh-masterduel.konami.net"));
                break;
            case 4: Phone();break;
            case 5: Recovery();break;
            case 6:
                Card("内存记录 · 最近 40 项",history.Count==0?"尚未手动提交解释。此处只保留规则和动作。":string.Join("\n",history.AsEnumerable().Reverse()));
                Card("就绪与失败计时 · 合成样例",sample.Export());
                break;
        }
        var inspect=Card("诊断证据","只读接口概况不包含地址或节点。复制的诊断移除输入、路径和请求内容。");
        Add(inspect,"进入真实只读观测",()=>Change(Experience.Live));
        Add(inspect,"复制脱敏诊断",()=>Copy(this,new RoutedEventArgs()));
        Add(inspect,"返回首页",()=>Nav.SelectedIndex=0);
    }
    void PaintPage()
    {
        int index=Nav.SelectedIndex;
        Home.Visibility=Dashboard.Visibility=Extra.Visibility=ProTabs.Visibility=SnapshotBox.Visibility=NoticeBar.Visibility=Visibility.Collapsed;
        notification=null;
        Extra.Children.Clear();coexistText=evidenceText=null;Scroll.ScrollToTop();
        homeReady=false;
        TrafficCard.Visibility=FavoriteCard.Visibility=Shortcuts.Visibility=demo||live?Visibility.Visible:Visibility.Collapsed;
        if(live){PaintLive(index);return;}
        if(!demo){PersonalStatus();if(!inTools && index is 0 or 1){PersonalPage(index);return;}}
        Footer.Text=demo?"模拟演示  ·  所有连接、延迟和用量均为示例，不影响真实网络。":(link.Active?"我的代理正在使用  ·  此页为离线预览，返回首页可断开":"离线预览  ·  不会改变当前网络");
        if(inTools){
            Extra.Visibility=ProTabs.Visibility=Visibility.Visible;
            Advanced();return;
        }
        if(index<0)return;
        Heading.Text=index==0?"网络总览":headings[index];
        Extra.Visibility=Visibility.Visible;
        switch(index)
        {
            case 0: Dashboard.Visibility=Visibility.Visible;MainView();break;
            case 1: ShowNodes();break;
            case 2: ShowSplit();break;
            case 3: ShowGames();break;
            case 4: ShowDevices();break;
            case 5: Settings();break;
        }
    }
    void Adapt()
    {
        var width=(ActualWidth>0?ActualWidth:Width)/scale;
        bool slim=(ActualHeight>0?ActualHeight:Height)/scale<735;
        Side.Width=new GridLength(width<795?159:185);
        Main.Margin=width<900?new Thickness(15,16,11,8):new Thickness(30,22,26,12);
        Favorites.Columns=width<835?2:4;
        Usage.Columns=width<820?2:4;
        Hero.Height=live?136:slim?136:182;
        Trend.Height=slim?54:68;
        ModePill.Padding=width<900?new Thickness(7,3,7,3):new Thickness(12,3,12,3);
        foreach(var b in new[]{DemoButton,LiveButton})b.Padding=width<930?new Thickness(8,6,8,6):new Thickness(15,8,15,8);
        Heading.FontSize=width<880?21:25;
        HeroCard.Margin=TrafficCard.Margin=FavoriteCard.Margin=new Thickness(0,0,0,slim?10:16);
        NodeStrip.Margin=slim?new Thickness(18,9,18,9):new Thickness(23,16,21,16);
        TrafficCard.Padding=FavoriteCard.Padding=slim?new Thickness(17,8,17,9):new Thickness(22,15,22,17);
        TrafficTitle.Margin=FavoriteTitle.Margin=new Thickness(0,0,0,slim?3:13);
        if(live){
            HeroCard.Margin=TrafficCard.Margin=FavoriteCard.Margin=new Thickness(0,0,0,slim?8:13);
            TrafficTitle.Margin=FavoriteTitle.Margin=new Thickness(0,0,0,slim?1:10);
        }
        if(width<795){HeroTitle.FontSize=23;HeroInfo.FontSize=12;}
        else {HeroTitle.FontSize=31;HeroInfo.FontSize=14;}
    }
}
