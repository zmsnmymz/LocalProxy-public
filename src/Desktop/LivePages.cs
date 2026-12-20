using System.Windows;
using System.Windows.Controls;
using System.Windows.Automation;
using System.Windows.Media;
using DshProxy.Runtime;

namespace DshProxy.Desktop;
public partial class Shell
{
    void LiveNodes()
    {
        var group=Card("最近选中与已有连接","两个时间分别取样。线路不同也可能是旧连接仍在使用，无法据此确认切换或故障。编号仅在本次观测有效。");
        var table=new Grid{Margin=new Thickness(0,10,0,0)};
        table.ColumnDefinitions.Add(new(){Width=new GridLength(115)});
        table.ColumnDefinitions.Add(new(){Width=new GridLength(172)});
        table.ColumnDefinitions.Add(new());
        var fields=new TextBlock[4,3];
        for(int r=0;r<4;r++){
            table.RowDefinitions.Add(new(){Height=GridLength.Auto});
            for(int col=0;col<3;col++){
                var cell=fields[r,col]=Small("");cell.Margin=new Thickness(0,3,7,2);
                if(r>0 && col<2){cell.FontWeight=FontWeights.DemiBold;cell.SetResourceReference(TextBlock.ForegroundProperty,"Ink");}
                Grid.SetRow(cell,r);Grid.SetColumn(cell,col);table.Children.Add(cell);
            }
        }
        group.Children.Add(table);
        var box=new WrapPanel{Margin=new Thickness(0,14,0,0)};
        var field=new TextBox{Width=155,Height=36,MaxLength=30,Text=search,Margin=new Thickness(0,0,12,6),
            ToolTip="搜索本次节点编号"};
        AutomationProperties.SetName(field,"搜索节点编号");
        var caption=Small("搜索  ");caption.Margin=new Thickness(0,0,0,6);box.Children.Add(caption);
        box.Children.Add(field);
        Dictionary<string,Button> options=[];
        foreach(string f in new[]{"全部","有连接","已选中","已收藏"})
            options.Add(f,Quick(box,f,()=>{filter=f;updateNodes?.Invoke();}));
        group.Children.Add(box);
        nodeHelp=Small("");group.Children.Add(nodeHelp);
        nodeList=new();group.Children.Add(nodeList);
        var groups=Card("更多线路信息","延迟来自原客户端的历史记录，本次未主动测速。");
        var rows=new StackPanel();groups.Children.Add(rows);
        string? lastState=null;
        updateNodes=()=>{
            var view=latest?.Snapshot;
            table.Visibility=view==null?Visibility.Collapsed:Visibility.Visible;
            if(view!=null){
                fields[0,0].Text="线路用途";
                fields[0,1].Text=$"最近选中   {latest?.GroupsAt:HH:mm:ss}";
                fields[0,2].Text=$"已有连接使用   {latest?.Sampled:HH:mm:ss}";
                int r=1;
                foreach(var name in new[]{"通用组","专用组","下载组"}){
                    fields[r,0].Text=Passive.Friendly(name);
                    fields[r,1].Text=Passive.Friendly(view.Groups.FirstOrDefault(g=>g.Name==name)?.Selected.Split(" → ")[^1]??"未知");
                    fields[r,2].Text=Passive.Friendly(view.Distribution(name));
                    r++;
                }
            }
            var selectedNodes=view?.Nodes.Where(n=>(filter switch{"有连接"=>n.Connections>0,"已选中"=>n.Selected,"已收藏"=>stars.Contains(n.Name),_=>true})
                && n.Name.Contains(search.Trim(),StringComparison.OrdinalIgnoreCase)).OrderByDescending(n=>stars.Contains(n.Name))
                .ThenByDescending(n=>n.Connections).ThenBy(n=>n.Name).ToList()??[];
            string state=filter+"-"+search+"-"+latest?.GroupsAt+"-"+string.Join(",",selectedNodes.Select(n=>n.Name+n.Connections+n.Selected+stars.Contains(n.Name)));
            if(state==lastState)return;
            lastState=state;
            foreach(var (name,button) in options) {
                button.SetResourceReference(StyleProperty,name==filter?"Primary":typeof(Button));
                button.Content=new TextBlock{Text=name};
                if(name==filter)((TextBlock)button.Content).Foreground=Brushes.White;
            }
            nodeHelp.Text=view==null?latest?.Issue??"正在读取节点…":selectedNodes.Count==0?"未找到节点。请修改编号或筛选条件。":
                $"{selectedNodes.Count} 个节点   ·   收藏仅本次有效";
            nodeList.Children.Clear();
            foreach(var n in selectedNodes){
                string status=(n.Selected?"最近选中":"未见选中")+"   ·   "+(n.Connections>0?n.Connections+" 条可见连接":"未观测到连接");
                Row(nodeList,"world",n.Connections>0?"#087763":"#476984",n.Name,status,stars.Contains(n.Name)?"★  已收藏":"☆  收藏",()=>{
                    if(!stars.Add(n.Name))stars.Remove(n.Name);
                    updateNodes?.Invoke();
                });
            }
            rows.Children.Clear();
            foreach(var g in view?.Groups??[]){
                var row=Small($"{Passive.Friendly(g.Name)}  ·  {g.Type}     {Passive.Friendly(g.Selected)}     "+(g.Delay.HasValue?$"组历史 {g.Delay} ms  ·  {g.Checked:MM-dd HH:mm:ss}":"延迟未知"));
                row.Margin=new Thickness(0,10,0,2);rows.Children.Add(row);
            }
        };
        field.TextChanged+=(_,_)=>{search=field.Text;updateNodes?.Invoke();};
        updateNodes();
    }
    void LiveApps(bool onlyGames)
    {
        long now=Environment.TickCount64;
        var sample=latest;
        if(onlyGames)GamePanel(GameCard.Overview(sample,now),false);
        var view=GameCard.FreshView(sample,now);
        if(view==null){Card("等待可见连接",GameCard.FrameStale(sample,now)?"上次样本已过期，等待新样本。":(sample?.Issue??"正在核对本机代理与连接来源。"));return;}
        var d=view.Counts;
        if(!onlyGames){
            var intro=Card("本次连接对照",$"{sample?.Sampled:HH:mm:ss} 观察到 {d.Total} 条，可比 {d.Total-d.Insufficient} 条。只比较线路类别，未经过代理的连接可能看不到。");
            var counts=new System.Windows.Controls.Primitives.UniformGrid{Columns=5,Margin=new Thickness(0,12,0,0)};
            int[] numbers=[d.Same,d.Repair,d.Pending,d.Unexplained,d.Insufficient];
            foreach(var category in Enum.GetValues<Difference>()){
                var p=new StackPanel();var n=Bold(numbers[(int)category].ToString(),22);
                if(category==Difference.Same || category==Difference.Unexplained && d.Unexplained>0)
                    n.SetResourceReference(TextBlock.ForegroundProperty,category==Difference.Same?"Green":"Amber");
                p.Children.Add(n);p.Children.Add(Small(Passive.Category(category)));counts.Children.Add(p);
            }
            intro.Children.Add(counts);
            var why=view.Apps.Where(f=>f.Difference==Difference.Insufficient).GroupBy(f=>f.Reason);
            if(d.Insufficient>0)intro.Children.Add(Evidence("汇总","查看无法比较的原因",string.Join("\n",why.Select(x=>$"{x.Sum(f=>f.Count)} 条   ·   {x.Key}"))));
        }
        var appsCard=Card(onlyGames?"游戏相关服务":"常用应用",onlyGames?
            "仅列出可见线索，商店、更新和辅助程序单独归类。程序名和服务地址都不能确认对局使用的线路。":
            "线路来自已有连接。展开可分别查看程序归属和策略判断的依据。");
        List<(string Name,string Glyph,string Color,GameId Id)> rows=[];
        if(!onlyGames){
            rows.AddRange([("ChatGPT","chat","#087763",GameId.None),("Codex","code","#60559C",GameId.None),("Steam 商店与社区","pad","#235789",GameId.None),("Steam 下载","down","#235789",GameId.None),("哔哩哔哩","tv","#A72F61",GameId.None)]);
        }
        var relevant=onlyGames?view.Apps.Where(GameCard.GameHint).ToArray():view.Apps;
        rows.AddRange(games.Where(g=>!onlyGames||relevant.Any(f=>f.GameSignal==g.Id)).Select(g=>(g.Name,g.Glyph,g.Color,g.Id)));
        if(onlyGames&&rows.Count==0)appsCard.Children.Add(Small("当前游戏未知。未列出的游戏也可以按进程检查。"));
        if(!onlyGames){
            foreach(var app in view.Apps.Select(f=>f.App).Distinct().Where(app=>app is not ("Steam 商店" or "Steam 社区") && !rows.Any(n=>n.Name==app)).ToList())
                rows.Add((app,"world","#41617B",GameId.None));
        }
        foreach(var r in rows){
            var flows=relevant.Where(f=>onlyGames?f.GameSignal==r.Id:r.Name=="Steam 商店与社区"?f.App is "Steam 商店" or "Steam 社区":f.App==r.Name).ToArray();
            var row=new DockPanel{Margin=new Thickness(0,12,0,2)};
            var icon=AppIcon(r.Name,r.Glyph,r.Color);icon.VerticalAlignment=VerticalAlignment.Top;DockPanel.SetDock(icon,Dock.Left);row.Children.Add(icon);
            var tag=Bold(flows.Length==0?"未观测到":flows.Sum(f=>f.Count)+" 条",14);
            tag.SetResourceReference(TextBlock.ForegroundProperty,flows.Length==0?"Note":"Green");
            tag.VerticalAlignment=VerticalAlignment.Top;DockPanel.SetDock(tag,Dock.Right);row.Children.Add(tag);
            var text=new StackPanel{Margin=new Thickness(0,0,10,0)};
            text.Children.Add(Bold(r.Name));
            if(flows.Length==0)text.Children.Add(Small("无法判断是否直连或离线"));
            else {
                foreach(var path in flows.GroupBy(f=>f.Path).Take(5))
                    text.Children.Add(Small($"{Passive.Friendly(path.Key)}    ·    {path.Sum(f=>f.Count)} 条"));
                var evidence=string.Join("\n\n",flows.Take(24).Select(f=>
                    $"{f.App} × {f.Count}  ·  {f.ApplicationConfidence}  /  {f.PolicyConfidence}\n"+
                    $"已观测  {Passive.Friendly(f.Path)}  ·  {f.SourceRule}\n"+
                    $"V2 推演  {Passive.Friendly(f.Expected)}  ·  {f.Code}  ·  {f.Reason}  ·  {Passive.Category(f.Difference)}"));
                text.Children.Add(Evidence(r.Name,"查看判断依据",evidence));
            }
            if(flows.Length>24)text.Children.Add(Small("详情列出前 24 项，统计包含全部。"));
            row.Children.Add(text);appsCard.Children.Add(new Border{Height=1,Background=(Brush)FindResource("Line"),Margin=new Thickness(0,10,0,0)});
            appsCard.Children.Add(row);
        }
        if(!onlyGames)Card("比较范围","按已进入代理的连接比较匿名分组。无法据此重建客户端先前的选择、真实公网地址或浏览记录。原规则的地域判断和共享服务可能缺少证据。");
    }
    Expander Evidence(string id,string title,string detail){
        var label=Small(detail);label.Margin=new Thickness(15,7,0,5);
        var expander=new Expander{Header=title,Content=label,IsExpanded=evidenceOpen.Contains(id),FontSize=12,Margin=new Thickness(0,5,0,0)};
        expander.SetResourceReference(Control.ForegroundProperty,"Green");
        expander.Expanded+=(_,_)=>evidenceOpen.Add(id);
        expander.Collapsed+=(_,_)=>evidenceOpen.Remove(id);
        return expander;
    }
    void LiveDevices()
    {
        var status=latest?.Local;
        var v=latest?.Snapshot;
        var panel=Card("这台电脑",status==null?"等待读取本机状态。":$"Windows 默认连接   ·   {status.SystemProxy}       自动配置服务   ·   {status.Pac}\n{status.Uu}。系统状态采样于 {status.Captured:HH:mm:ss}。");
        if(latest is {} current)panel.Children.Add(Small(current.Ok?$"Mihomo {current.Version}   ·   {(current.Mixed?"代理监听已确认":"未确认代理监听")}   ·   工作集 {current.WorkingMiB} MiB":current.Issue));
        if(status!=null){
            var components=Card("运行组件","内存为各进程的工作集，进程存在无法证明服务功能正常。");
            foreach(var c in status.Components){
                var line=new DockPanel{Margin=new Thickness(0,10,0,3)};
                var size=Small(c.WorkingMiB==null?"未知":c.WorkingMiB+" MiB");DockPanel.SetDock(size,Dock.Right);line.Children.Add(size);
                var name=Bold(c.Name,14);name.Width=142;line.Children.Add(name);line.Children.Add(Small(c.State));components.Children.Add(line);
            }
        }
        if(v!=null){
            int passed=v.Additional.Count(x=>x.Verified);
            Card("分流规则核对",$"运行中共 {v.RuleCount} 条。域名与组类别匹配 {v.DomainMatches} / 167，附加规则特征匹配 {passed} / {v.Additional.Length}。"+(passed==v.Additional.Length && v.DomainMatches==167 && v.RuleCount==188?"核对范围包含进程、内网地址和地域规则。":"部分规则有变化，请查看离线报告并核实旧系统版本。"));
        }
        Card("手机与其他设备","只读观测不开放共享，也不获取设备名称。请在当前管理软件中查看或更改授权。");
    }
}
