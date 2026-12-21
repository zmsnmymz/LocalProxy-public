using System.ComponentModel;
using System.IO;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Media;
using DshProxy.Core;
using DshProxy.Desktop.Proxy;

namespace DshProxy.Desktop;

public partial class Shell
{
    readonly Coordinator manager=new();
    Connection link=>manager.Link;
    List<PersonalNode> personal=>manager.Nodes;
    readonly bool interrupted=EngineFile.Interrupted();
    System.Windows.Forms.ToolStripItem? disconnectItem;
    int chosen {get=>manager.Selected;set=>manager.Selected=value;}
    bool leaving;
    string setup="";
    bool synthetic=>link.Station!=null;
    string Alias(int n)=>n>=0&&n<personal.Count?personal[n].Name:"未选择";
    string Compact(int n){
        var label=new System.Globalization.StringInfo(Alias(n));
        return label.LengthInTextElements>12?label.SubstringByTextElements(0,10)+"…"+(n+1):Alias(n);
    }
    TextBlock? coexistText;
    void RefreshCoexistence(){
        if(Backgrounded)return;
        RefreshEvidence();
        if(!leaving&&!demo&&!live&&coexistText is {IsLoaded:true} view&&link.Gateway is {} gate)
            view.Text=gate.Coexist.Summary();
    }
    void CoexistencePanel(EntryGate gate){
        var panel=Card("与 UU 自动共存","只代理主动设置本入口的应用。UU 和游戏原有的网络连接保持原路，新装游戏也无需登记。");
        coexistText=Small(gate.Coexist.Summary());
        coexistText.Margin=new Thickness(0,6,0,0);panel.Children.Add(coexistText);
    }
    void PersonalChanged(){
        if(leaving||live||demo)return;
        PersonalStatus();
        if(!inTools && Nav.SelectedIndex is 0 or 1 or 3)PaintPage();
        else Footer.Text=link.Active?"我的代理正在使用  ·  此页为离线预览":"已断开  ·  请在试用应用中取消临时代理";
    }
    async void ExitPersonal(object? sender,CancelEventArgs e){
        if(!link.Active&&!manager.Busy){personal.Clear();return;}
        e.Cancel=true;
        if(leaving)return;
        leaving=true;
        link.RevokeStandard();
        await StopSession();
        while(manager.Busy)await Task.Delay(20);
        await Dispatcher.InvokeAsync(()=>Close(),System.Windows.Threading.DispatcherPriority.Background);
    }
    void PersonalStatus(){
        string state=link.Active?link.Stage:"未连接";
        ModeTag.Text=synthetic?"合成验证":link.Active?"我的代理 · "+(link.Busy?"处理中":"使用中"):"离线";
        if(tray!=null)tray.Text="DshProxy  ·  "+(synthetic?"合成验证  ":"")+state+
            (link.Gateway is {} gate && (gate.Open||gate.AiOpen)?"\n127.0.0.1:"+gate.Port:"");
        if(disconnectItem!=null)disconnectItem.Enabled=link.Active&&!link.Stopping;
        LiveButton.IsEnabled=DemoButton.IsEnabled=!link.Active;
        Power.IsEnabled=!link.Stopping;
    }
    void PersonalPage(int index){
        Extra.Visibility=Visibility.Visible;
        Heading.Text=index==0?"我的代理":"我的节点";
        Footer.Text=synthetic?"合成验证  ·  只在本机回环传递测试请求，未访问公网或 V1。":
            "仅供设置了此代理的应用使用  ·  收至托盘保持运行，退出则断开。";
        bool firstUse=manager.Attached&&!manager.Lab&&!synthetic&&!link.Active&&!manager.Busy&&
            manager.Store!.State=="ok"&&manager.Version==0&&manager.Records.Count==0;
        if(firstUse){
            var welcome=Card("这是独立的新资料库","如果用过 0.19.0，请在首次保存前导入。旧版资料仍在原处。新用户可直接添加节点。");
            Add(welcome,"从 0.19.0 导入已保存资料",ImportSavedNineteen).Name="WelcomeImport";
        }
        if(index==0){
            Dashboard.Visibility=Visibility.Visible;
            HeroHint.Text=synthetic?"本机验证   /   Hysteria2":"仅供设置了此代理的应用使用";
            HeroTitle.Text=link.Active?link.Stage:"尚未连接";
            HeroInfo.Text=link.Busy?"正在处理  ·  "+Compact(link.Candidate):
                link.Current>=0?"最近一次目标验证  ·  "+link.Confirmed:link.Isolated?"普通新连接已暂停。请选择其他通用节点恢复。":link.Active?"只有应用主动使用此地址才会通过选定节点联网。":
                firstUse?"从 0.19.0 导入，或添加新线路。":personal.Count==0?"先添加一条 Hysteria2 线路，其他应用保持原有设置。":"连接后可直接打开独立 Edge，其他应用保持原有设置。";
            PowerText.Text=link.Stopping?"断开中":link.Busy?"取消":link.Active?"断开":"连接";
            Power.ToolTip=link.Active?"关闭入口和已有隧道":"启动个人代理，仅供主动设置的应用使用";
            AutomationProperties.SetName(Power,PowerText.Text);
            NodeLabel.Text="已选择";NodeName.Text=Compact(chosen);NodeName.ToolTip=Alias(chosen);
            AreaLabel.Text="已确认线路";Region.Text=link.Current<0?"—":Compact(link.Current);
            PingLabel.Text="本机端口";Ping.Text=link.Gateway?.Port.ToString()??"—";
            SelectNode.Content=link.Active?"切换节点  ›":"管理节点  ›";
        }
        if(index==0&&manager.Attached&&!manager.Lab&&!synthetic&&link.Gateway is {} browserGate&&
            (browserGate.Open||browserGate.AiOpen||browserGate.Edge!=null))EdgeCard(browserGate);
        if(index==0&&link.Gateway is {} current)CoexistencePanel(current);
        if(index==0&&manager.Attached)ShowGroups();
        if(link.Message.Length>0&&!link.Busy)Card("连接提示",link.Message);
        if(interrupted)Card("上次可能没有正常结束","未恢复任何连接。请取消试用应用中的旧代理地址。无法确认归属的旧目录已保留，详见离线恢复说明。");
        if(link.Active && link.Gateway is {} gate && (gate.Open||gate.AiOpen)){
            var app=Card("给一个应用使用",$"HTTP 代理  ·  {gate.Address}      用户名  v2\n普通 HTTP 代理无法验证入口身份。请先清除应用里的代理或关闭该应用，再断开、换端口或退出。"+(!manager.Lab&&!synthetic&&manager.Attached?"\n也可把 HTTPS 清单 .txt 拖到这里，由 Windows curl 按规则分流。":""));
            if(!manager.Lab&&!synthetic&&manager.Attached)AllowCurlList(app);
            Add(app,"复制代理地址",()=>{try{Clipboard.SetText(gate.Address);Footer.Text="已复制地址，未包含密码。";}catch{Footer.Text="复制失败，请手动填写上面的地址。";}});
            Add(app,manager.Port!=0&&manager.Records.Any(n=>n.Remember)?"查看应用密码":"查看本次密码",()=>ShowPassword(gate));
            if(!manager.Lab&&!synthetic&&manager.Attached){
                if(gate.Standard is {} permission){
                    bool tls=permission.Identity!=null;
                    var permissionCard=Card(tls?"已开启 HTTPS 代理":"已开启普通 HTTP 自动分流",
                        (tls?$"https://127.0.0.1:{gate.Port}  ·  用户名 {permission.User}\n仅支持单独信任入口证书并固定公钥的应用。桌面重开后，需更新证书、公钥和密码。":
                        "用户名 v2-auto  ·  重开桌面或应用后，需重新授权并更新密码。")+
                        (permission.Persistent?"\n保留本次桌面和应用时，可用原设置重新连接相同的固定端口。":"\n本次断开后授权即失效。"));
                    if(permission.Identity is {} identity){
                        Add(permissionCard,"保存公开证书",()=>ExportIdentity(gate,identity));
                        Add(permissionCard,"复制公钥摘要",()=>{
                            if(gate.Standard?.Identity!=identity)return;
                            try{Clipboard.SetText(identity.Pin);Footer.Text="仅复制了公钥摘要，请在应用中单独固定。";}
                            catch{Footer.Text="未能复制公钥摘要，请重试。";}
                        });
                    }
                    Add(permissionCard,"查看自动分流密码",()=>ShowPassword(gate,permission));
                    Add(permissionCard,"撤销自动分流",()=>{link.RevokeStandard();PaintPage();});
                }else{
                    Add(app,"开启 HTTPS 自动分流",()=>OpenStandard(gate,true));
                    Add(app,"普通 HTTP 自动分流",()=>OpenStandard(gate,false));
                }
                if(index==0){
                    Add(app,"收至托盘继续运行",()=>{if(tray!=null)Hide();});
                    Add(app,"立即断开并退出",()=>Close());
                }
            }
            if(!synthetic&&gate.Open)Add(app,"验证目标",()=>Confirm(link.Ready)).ToolTip="确认后仅访问 example.com";
            if(index==1)Add(app,"断开",async ()=>await StopSession());
            if(index==0)Card("切换只影响新连接","旧连接可能继续走原来的线路。验证需要你确认，目标可达也无法独立证明公网出口。\n没有就绪的 AI 专用组时，受保护目标会被拒绝。");
        }
        if(!link.Active&&link.Standard!=null&&!manager.Lab&&!synthetic){
            var paused=Card("自动分流已暂停","桌面和应用未退出时，可重新连接相同的固定端口。普通 HTTP 代理请先清除应用设置。退出桌面后需重新授权。");
            Add(paused,"撤销自动分流",()=>{link.RevokeStandard();PaintPage();});
        }
        if(index==1 || !link.Active){
            var list=Card(personal.Count==0?"添加第一条线路":"Hysteria2 线路",
                link.Active?"点击切换后验证新请求。编辑或删除节点前，请先断开。":"可选仅本次或保存在这台电脑。请在本机输入认证信息。");
            if(!link.Active){
                var add=Add(list,"＋  添加节点",()=>EditNode(-1));add.Name="NewNode";add.Style=(Style)FindResource("Primary");
                add.Content=new TextBlock{Text="＋  添加节点",Foreground=Brushes.White};
                Add(list,"选择独立内核",InstallCore);
                if(manager.Attached)Add(list,"从本机导入",PickFile);
            }
            for(int i=0;i<personal.Count;i++){
                int n=i;
                bool ai=manager.Attached&&manager.Records[n].Dedicated;
                var row=new WrapPanel{Margin=new Thickness(0,12,0,0)};
                row.Children.Add(new TextBlock{Text=((ai?manager.PrivateSelected:chosen)==n?"●  ":"    ")+(ai?"AI · ":"")+Alias(n)+(manager.Attached&&manager.Records[n].Remember?"  本机":""),Width=242,FontWeight=FontWeights.DemiBold,
                    TextWrapping=TextWrapping.NoWrap,TextTrimming=TextTrimming.CharacterEllipsis,ToolTip=personal[n].LocalSummary()+(manager.Attached?"  ·  "+manager.Id(n):"")});
                var select=Quick(row,link.Ready==n&&!link.Isolated?"正在使用":link.Active?"切换并验证":chosen==n?"已选择":"选择",()=>Choose(n));
                select.IsEnabled=!manager.Busy&&(n!=link.Ready||link.Isolated)&&(!link.Active||!ai);
                if(ai)select.Content=link.Dedicated==n?"AI 正在使用":link.Active?"断开后选择":"选为 AI";
                select.Name="Line"+n;
                if(!link.Active){
                    Quick(row,"编辑",()=>EditNode(n)).Name="Edit"+n;
                    Quick(row,"忘记",()=>Alert("删除后需要重新填写这条线路。","确认删除",()=>RemoveNode(n))).Name="Remove"+n;
                }
                list.Children.Add(row);
            }
            if(index==1&&!link.Active&&chosen>=0)Add(list,"回首页连接",()=>Nav.SelectedIndex=0);
            if(!link.Active){
                var hint=setup.Length>0?setup:File.Exists(EngineFile.Default)?"连接前将重新核验本地内核。":"尚未准备内核。请阅读随包的《内核准备》，选择可信的本地独立副本。";
                Card("使用范围",hint+"\n仅支持 HTTP CONNECT 到 HTTPS 域名的 443 端口。AI 专用组未就绪时会拒绝相关目标。");
            }
        }
    }
    void InstallCore(){
        if(link.Active)return;
        var open=new Microsoft.Win32.OpenFileDialog{Title="选择独立的 Mihomo v1.19.29 x64 副本",Filter="独立内核|*.exe",AddToRecent=false};
        if(open.ShowDialog(this)!=true)return;
        try{EngineFile.Install(open.FileName);setup="独立内核已核验并准备好。";}
        catch{setup="未能安装。请核对独立副本的版本与摘要，确认便携目录可写，原有文件不会被覆盖。";}
        PaintPage();
    }
    void ExportIdentity(EntryGate gate,ProxyIdentity identity){
        var save=new Microsoft.Win32.SaveFileDialog{Title="仅给这个应用使用，不要安装到系统",
            FileName="LocalProxy-entry.pem",DefaultExt=".pem",Filter="公开证书|*.pem",AddToRecent=false};
        if(save.ShowDialog(this)!=true||gate!=link.Gateway||gate.Standard?.Identity!=identity)return;
        try{identity.WritePublic(save.FileName);Footer.Text="已保存公开证书。请在应用内指定并固定公钥，不要安装到系统。";}
        catch{Footer.Text="未保存。请选择本机上的新文件名，不会覆盖已有文件。";}
    }
    void OpenStandard(EntryGate gate,bool secure){
        if(manager.Lab||!manager.Attached||manager.Busy||manager.Editing||!manager.CanManage()||gate!=link.Gateway)return;
        string setupText=secure?"只在支持 HTTPS 代理的应用中使用。先为该代理单独指定公开证书并固定公钥，确保失败时不回退。切勿安装到系统。\n确认后使用下方 HTTPS 地址和用户名 v2-secure。":"普通 HTTP 无法核实入口身份。请先清除代理或关闭应用，再断开或退出。用户名 v2-auto。";
        if(MessageBox.Show(this,setupText+"\n原生规则由本机代理代连。仅绑定首次认证的进程。重开应用或退出桌面后需重新授权。是否开启？",
            "应用自动分流",MessageBoxButton.YesNo,MessageBoxImage.Question,MessageBoxResult.No)!=MessageBoxResult.Yes)return;
        try{
            if(manager.Busy||manager.Editing||!manager.CanManage()||gate!=link.Gateway||manager.Store?.Blocked!=false)return;
            var grant=link.PermitStandard(secure);PaintPage();if(!secure)ShowPassword(gate,grant);
        }catch{Footer.Text="未开启自动分流。请确认会话正常并重试。";}
    }
    void ShowPassword(EntryGate gate,StandardGrant? grant=null){
        if((!gate.Open&&!gate.AiOpen)||gate!=link.Gateway)return;
        var pane=new StackPanel{Margin=new Thickness(22)};
        var dialog=new Window{Owner=this,Title=grant==null?"应用代理密码":"单应用自动分流 · 用户名 "+grant.User,Width=475,Height=203,Background=(Brush)FindResource("Panel"),Content=pane,
            WindowStartupLocation=WindowStartupLocation.CenterOwner,ShowInTaskbar=false};
        var text=new TextBlock{FontFamily=new FontFamily("Consolas"),FontSize=16,Margin=new Thickness(0,18,0,16)};
        pane.Children.Add(new TextBlock{Text="按住下方按钮查看，松开隐藏。请勿分享或截图。"});
        pane.Children.Add(text);
        var reveal=new Button{Content="按住查看密码"};
        reveal.PreviewMouseLeftButtonDown+=(_,_)=>{if(gate==link.Gateway&&(gate.Open||gate.AiOpen)&&(grant==null||grant==gate.Standard))text.Text=grant?.Password??gate.Password;};
        reveal.PreviewMouseLeftButtonUp+=(_,_)=>text.Text="";
        reveal.MouseLeave+=(_,_)=>text.Text="";
        dialog.Deactivated+=(_,_)=>text.Text="";
        pane.Children.Add(reveal);
        dialog.ShowDialog();text.Text="";
    }
    void EditNode(int n){
        if(link.Active||n<0&&personal.Count>=32){Alert("请先断开或将节点数减少至 32 条以内。","知道了",()=>{});return;}
        if(manager.Busy)return;
        var current=manager.Attached&&n>=0?manager.Records[n]:null;
        var w=new NodeEditor(n<0?null:personal[n],dark,current?.Remember??false,current?.Dedicated??false){Owner=this,WindowStartupLocation=WindowStartupLocation.CenterOwner};
        manager.Editing=true;
        try{if(w.ShowDialog()!=true||w.Result==null)return;}finally{manager.Editing=false;}
        if(personal.Where((_,i)=>i!=n).Any(x=>x.Name.Equals(w.Result.Name,StringComparison.OrdinalIgnoreCase))){Alert("名称已存在，请使用不同名称。","知道了",()=>{});return;}
        if(manager.Attached){
            var rows=manager.Records.ToList();
            var item=Coordinator.New(w.Result,w.Dedicated,w.Remember,current?.Id);
            if(n<0)rows.Add(item);else rows[n]=item;
            if(!manager.Edit(rows,item.Dedicated?manager.Id(chosen):item.Id,item.Dedicated?item.Id:manager.Id(manager.PrivateSelected),manager.Port))SaveError();
            return;
        }
        if(n<0){chosen=personal.Count;personal.Add(w.Result);}else personal[n]=w.Result;
        PaintPage();
    }
    void RemoveNode(int n){
        if(link.Active)return;
        if(manager.Attached){
            var rows=manager.Records.ToList();rows.RemoveAt(n);
            if(!manager.Edit(rows,manager.Id(chosen),manager.Id(manager.PrivateSelected),manager.Port))SaveError();
            return;
        }
        personal.RemoveAt(n);chosen=personal.Count==0?-1:chosen>n?chosen-1:Math.Min(personal.Count-1,chosen);PaintPage();
    }
    async void Choose(int n){
        if(link.Busy||link.Stopping)return;
        if(link.Active){Confirm(n);return;}
        if(manager.Attached){await manager.Desktop("select",n);return;}
        chosen=n;PaintPage();
    }
    void Confirm(int n){
        async void Go(){
            Nav.SelectedIndex=0;
            if(manager.Attached)await manager.Desktop("select",n);
            else {chosen=n;await link.Start(personal,n,true);}
        }
        if(synthetic){Go();return;}
        Alert("将通过所选节点向 https://example.com/ 发送一次 HTTPS 请求。失败时至多再验证一次旧线路和一次 AI 线路。仅在共享状态不可靠时断开整个入口。","继续验证",Go);
    }
    async void TogglePersonal(){
        if(link.Active||manager.Busy){await StopSession();return;}
        if(manager.Attached&&manager.Store!.Blocked){Alert("配置需要恢复。请先进入设置查看恢复选项。","打开设置",()=>Nav.SelectedIndex=5);return;}
        if(manager.Attached&&manager.PrivateSelected<0&&manager.Records.Any(x=>x.Dedicated)){
            Alert("原 AI 节点的凭据不可用，请先手动选择其他专用节点。","选择节点",()=>Nav.SelectedIndex=1);return;
        }
        if(chosen<0){Alert("先添加或选择一条通用 Hysteria2 线路。","添加节点",()=>EditNode(-1));return;}
        if(manager.Attached&&!synthetic&&(manager.PrivateSelected>=0||personal[chosen].Fingerprint!=null)){
            Alert("连接时通过各选定组分别验证一次 example.com，最多两次。验证不能证明真实 AI 服务可达。","同意并连接",async()=>await manager.Desktop("connect"));return;
        }
        if(manager.Attached)await manager.Desktop("connect");else await link.Start(personal,chosen,synthetic);
    }
}
