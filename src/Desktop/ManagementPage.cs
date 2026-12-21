using System.IO;
using System.Windows;
using System.Windows.Controls;
using DshProxy.Core;
using DshProxy.Runtime;

namespace DshProxy.Desktop;
public partial class Shell
{
    internal void ActivateOwner(bool lab){
        manager.CanManage=()=>!demo&&!live&&!leaving;
        manager.Attach(policy,lab);
        manager.Changed=()=>{if(!leaving&&!demo&&!live){PersonalStatus();PaintPage();}};
        manager.ConfirmEmergency=()=>!lab&&MessageBox.Show(this,"本机命令行请求撤销自动分流并立即断开。普通 HTTP 应用请清除代理设置。是否继续？","断开 V2",
            MessageBoxButton.YesNo,MessageBoxImage.Warning,MessageBoxResult.No)==MessageBoxResult.Yes;
        Closed+=(_,_)=>manager.Dispose();
        PaintPage();
    }
    Task StopSession()=>manager.Attached?manager.Disconnect():link.Stop();
    void SaveError()=>Alert("未保存。请检查磁盘、名称或线路档位是否重复、是否超过 32 条。若上次写入被打断，请先恢复配置。","知道了",()=>{});
    TextBlock? evidenceText;
    void RefreshEvidence(){
        if(evidenceText==null||leaving||demo||live)return;
        var p=link.Paths();
        static string Row(string label,Proxy.GroupStatus x){
            string target=x.Target switch{"recent"=>"近期探测成功","stale"=>"探测已过期",_=>"无验证结果"};
            return label+(x.Accepting?"开放":"暂停")+" · "+target+" · "+PathEvidence.Describe(x.Traffic);
        }
        evidenceText.Text=(p.Listening?"本机端口正在监听":"未确认本机监听")+"。回传只说明收到了数据，无法确认应用操作成功。\n"+
            Row("普通入口",p.General)+"\n"+Row("AI 入口",p.Dedicated);
    }
    void ShowGroups(){
        var ai=link.DedicatedError!=null?"验证失败，已阻断":manager.PrivateSelected<0?"未配置，保护目标已阻断":
            link.Dedicated>=0?Compact(link.Dedicated)+(link.AiVerifiedAt is {} d?$"  ·  {d.ToLocalTime():HH:mm:ss} 已验证":"  ·  目标未验证"):
            Compact(manager.PrivateSelected)+"  ·  未连接";
        string general=link.Isolated?"已暂停，等待选择其他线路":Compact(link.Ready<0?chosen:link.Ready)+(link.VerifiedAt is {} g?$"  ·  {g.ToLocalTime():HH:mm:ss} 已验证":"  ·  目标未验证");
        var description=manager.Last switch{
            "write_failed" or "save_failed"=>"磁盘写入失败。请检查磁盘空间，断开后恢复。",
            "compensated"=>"切换失败，已重新核验原线路。",
            "general_unavailable"=>"仅普通新连接暂停，请另选通用节点。",
            "recovery_failed"=>"线路无法恢复，V2 入口已关闭。",
            "restored_offline"=>"已恢复配置。请核对后手动连接。",
            "no_valid_revision"=>"暂时无法核实完整版本。请保留资料目录并查看离线恢复说明。",
            _=>""};
        if(manager.Store!.Blocked)description=manager.Store.State=="index_damaged"?
            "资料索引暂时无法读取或已损坏。请先关闭占用文件的程序并重开。仍有问题时，在设置中恢复已核实的加密副本。":
            "上次保存未完成或文件损坏，已暂停新操作。请先断开并恢复。";
        if(manager.Store.Missing>0)description="部分节点的密钥不可用，已排除。请在本机重新录入。";
        if(link.Isolated)general="已暂停  ·  请选择其他通用节点";
        var box=Card("通用组  ·  "+general,"AI 专用组  ·  "+ai+"\n仅限已设置代理的应用  ·  配置 "+manager.Version+
            (description.Length>0?"\n"+description:""));
        if(link.Gateway!=null){evidenceText=Small("");box.Children.Add(evidenceText);RefreshEvidence();}
        Add(box,"权限与恢复",()=>Nav.SelectedIndex=5);
        if(manager.Latest is {Origin:not "desktop"})Add(box,"核对待批准的操作",()=>Nav.SelectedIndex=5);
    }
    void ImportSavedNineteen(){
        Alert("请先退出 0.19.0。只导入同一账户当前保存的节点、分组、端口与规则。旧资料保持原样，应用密码会更换，不继承授权或自动连接。","确认导入",()=>{
            if(!manager.ImportPrevious(nineteen:true))
                Alert("未完成导入。请确认旧版已退出、原资料完整且新版尚未保存配置。无法确认时，请先回旧版检查。","知道了",()=>{});
            else Alert("资料已导入，仍处于断开状态。连接后请在已配置的应用中更新代理密码。","知道了",()=>{Nav.SelectedIndex=0;PaintPage();});
        });
    }
    void AgentCard(){
        Footer.Text="仅管理本机 V2  ·  授权与 V1、系统代理和示例演示分开";
        var p=manager.Latest;
        string scope="默认只可查询和预览。操作须核对后批准，授权一次有效，最迟 90 秒到期。";
        string Local(string? id){
            var row=manager.Records.FirstOrDefault(x=>x.Id==id);
            return row==null?id??"—":row.Value.Name+" ("+row.Id+")";
        }
        if(p!=null){
            var r=p.Request;
            string change=r.Action switch{
                "connect"=>"连接选定线路","disconnect"=>"断开 V2 及所有隧道","select"=>"切换线路",
                "rollback"=>"恢复配置 "+r.Revision,"import"=>"导入本机所选 "+manager.Batch?.Nodes.Length+" 条",
                "download"=>(r.Path=="entry"?"通过当前应用认证入口下载":"通过内核测量指定候选")+" · "+r.Family+"，不切换","compare"=>"比较两条通用线路，不切换","probe"=>"测量一个候选节点","deny"=>"拒绝域名 "+r.Domain,"remove"=>"移除拒绝 "+r.Domain,_=>"未知"};
            var limits=r.Action=="compare"?DownloadBudget.Pair:r.Action=="download"?DownloadBudget.Single(r.Family,r.Family!,r.Sample):null;
            scope=$"{p.Origin.ToUpperInvariant()} 申请{change}  ·  配置 {manager.Version}  ·  {p.Deadline.ToLocalTime():HH:mm:ss} 前有效\n"+
                $"{string.Join("、",p.Affected.Select(x=>x=="general"?"通用组":x=="measurement"?"仅对比":x=="dedicated"?"AI 专用组":"本机配置"))}   {Local(p.From)} → {Local(p.To)}"+
                (r.Domain==null?"":r.Kind=="suffix"?"（含子域）":"（精确）")+
                (limits!=null?$"\n{(manager.Lab?"合成回环":"speed.cloudflare.com")} · {limits.Requests} 次，共 {limits.Requests*limits.Bytes/1_000_000} MB、{limits.Seconds} 秒。无进展 {limits.IdleSeconds} 秒、失败或撤销即停，不重试。":p.Budget>0?$"\n验证目标 {(manager.Lab?"本机合成":"example.com")}，最多 {p.Budget} 次。":"\n无目标验证请求。")+
                (limits!=null?"":p.Disconnects?"已有连接将断开。":p.Budget==3?"切换失败先恢复旧线，再单独核验 AI。共享状态不明时全部停止。":"不自动切换其他线路。")+
                (p.Budget>=2&&(r.Action=="select"||r.Action=="rollback")?"\n切换中撤销将暂停普通新连接。仅在共享状态及 AI 最近验证可靠时保留 AI，否则两组和已有隧道都会关闭。":
                    p.Budget>0&&r.Action=="connect"?"\n连接中撤销将停止两组。普通首验失败时可单独保留已核实的 AI 入口。":"")+
                "\n计划 "+p.Id;
        }
        if(p!=null)scope+="\n仅限本次操作，批准后最多 90 秒有效。";
        var card=Card(manager.Permitted?"已批准一次操作":"Agent 权限",scope);
        var bridge=manager.LatestBridge;
        if(p!=null&&p.Origin!="desktop"&&!manager.Busy){
            Add(card,"允许 CLI 一次",()=>manager.Approve(p.Id,"cli")).Name="ApproveCli";
            if(bridge!=null)Add(card,"允许 MCP "+bridge.Pid+" 一次",()=>{
                if(manager.LatestBridge==bridge)manager.Approve(p.Id,"mcp");else PaintPage();
            }).Name="ApproveMcp";
        }
        Add(card,"撤销授权",manager.Revoke).Name="Revoke";
        var offline=Card("断开与恢复","断开只影响 V2，不依赖保存成功。索引损坏时只恢复当前已提交副本，其他恢复会生成新版本。退出清除未保存的节点。");
        Add(offline,"断开 V2",async()=>await StopSession()).Name="StopV2";
        if(!link.Active&&!manager.Busy){
            Add(offline,"恢复可用配置",()=>Alert(manager.Store!.State=="index_damaged"?"仅恢复当前提交的加密副本。被占用或缺少可信副本时会停止。":"恢复会替换当前节点和规则，移除该版本没有的节点。失效的密钥不会恢复。","确认恢复",()=>{
                manager.Recover();Nav.SelectedIndex=0;PaintPage();
            })).Name="RestoreProfile";
            if(manager.Version==0&&manager.Records.Count==0){
                Add(offline,"从 0.19.0 导入已保存资料",ImportSavedNineteen).Name="ImportNineteen";
                Add(offline,"从 0.6.0 复制已保存资料",()=>Alert("请先自行退出旧版。只从同一账户的 0.6.0 当前有效版本复制节点、分组、端口与规则。旧目录保持原样，授权不继承。","确认复制",()=>{
                    if(!manager.ImportPrevious())Alert("未复制。请确认旧版已退出、有有效资料，并且凭据完好。","知道了",()=>{});
                }));
            }
            var port=Card("本机端口","可选 20000 至 65535，0 表示每次随机。固定端口配合保存的节点会加密保留应用密码，重连不用重新填写。端口被占用时停止连接，不自动换端口。");
            if(manager.Port!=0&&manager.Records.Any(n=>n.Remember)){
                Add(port,"更换应用密码",()=>Alert("原密码将失效。请在用到此入口的应用里更新密码。","确认更换",()=>{
                    if(!manager.RotateEntry())SaveError();
                    else Alert("旧密码已撤销。连接后可在首页查看新密码。","知道了",()=>{});
                }));
            }
            var value=new TextBox{Width=160,HorizontalAlignment=HorizontalAlignment.Left,Margin=new Thickness(0,8,0,0),MaxLength=5,Text=manager.Port.ToString()};
            port.Children.Add(value);
            Add(port,"保存端口",()=>{
                if(!int.TryParse(value.Text,out var n)||!LocalStore.ValidPort(n))Alert("请输入 0 或 20000 至 65535。","知道了",()=>{});
                else if(!manager.Edit(manager.Records.ToList(),manager.Id(chosen),manager.Id(manager.PrivateSelected),n))SaveError();
            });
        }
    }
    bool BindRow(ImportRow[] rows,int index){
        int i=Array.FindIndex(rows,x=>x.Index==index);
        if(i<0||rows[i].Pending is not {} source)return false;
        var input=new PasswordBox{MaxLength=96,Margin=new Thickness(0,12,0,12)};
        var accept=new Button{Content="用独立核实的指纹创建严格候选",IsDefault=false,Padding=new Thickness(10)};
        var panel=new StackPanel{Margin=new Thickness(22)};
        panel.Children.Add(new TextBlock{Text=source.Preview()+"\n\n源配置要求跳过证书校验，无法直接启用。请从服务商或自行保管的证书取得适用于此地址与端口的 SHA-256 指纹。没有可靠依据请关闭。不会修改原文件。",TextWrapping=TextWrapping.Wrap});
        panel.Children.Add(input);panel.Children.Add(accept);
        var w=new Window{Title="核对单条线路的信任来源",Width=490,SizeToContent=SizeToContent.Height,WindowStartupLocation=WindowStartupLocation.CenterOwner,
            Owner=Application.Current.Windows.OfType<ImportPicker>().FirstOrDefault()??(Window)this,Content=panel,ShowInTaskbar=false};
        accept.Click+=(_,_)=>{
            try{
                var node=source.Confirm(input.Password,true);
                rows[i]=new(index,node,"ok",rows[i].Dedicated);w.DialogResult=true;
            }catch(ArgumentException e){MessageBox.Show(w,e.Message,"未创建");}
        };
        return w.ShowDialog()==true;
    }
    void PickFile(){
        if(manager.Busy||link.Active)return;
        var picker=new Microsoft.Win32.OpenFileDialog{Title="选择本机节点文件",Filter="节点文件|*.yaml;*.yml;*.json",AddToRecent=false,Multiselect=false};
        manager.Editing=true;
        try{
            if(picker.ShowDialog(this)!=true)return;
            var path=Proxy.EngineFile.Local(picker.FileName);
            using var f=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read);
            if(f.Length is 0 or >524288)throw new InvalidDataException();
            using var reader=new StreamReader(f,new System.Text.UTF8Encoding(false,true));
            var rows=NodeFile.Parse(reader.ReadToEnd(),personal).ToArray();
            var dialog=new ImportPicker(rows.Select(x=>(x.Index,x.Pending?.Preview()??x.Node?.LocalSummary()??"条目 "+(x.Index+1),
                x.Pending!=null?"confirm":x.Code,x.Dedicated)).ToArray(),i=>BindRow(rows,i)){Owner=this};
            if(dialog.ShowDialog()!=true)return;
            foreach(var row in rows.Where(x=>dialog.Selected.Contains(x.Index)&&x.Node?.Fingerprint!=null)){
                if(MessageBox.Show(this,row.Node!.LocalSummary()+"\n仅绑定这一条线路，使用已核实的服务端证书 SHA-256 指纹。请与可信来源逐字核对。\n"+row.Node.Fingerprint+
                    "\n尚未验证可达性。确认采用此证书？","确认本机证书绑定",MessageBoxButton.YesNo,MessageBoxImage.Warning,MessageBoxResult.No)!=MessageBoxResult.Yes)return;
            }
            var lifetime=MessageBox.Show(this,"要将所选节点保存在这台电脑吗？\n选“否”仅在本次会话使用，退出后清除。选“是”可在下一步保存或交给 Agent 申请。","节点使用范围",
                MessageBoxButton.YesNoCancel,MessageBoxImage.Question,MessageBoxResult.No);
            if(lifetime==MessageBoxResult.Cancel)return;
            if(!manager.Stage(rows,dialog.Selected,lifetime==MessageBoxResult.Yes)){SaveError();return;}
            if(lifetime==MessageBoxResult.No){if(!manager.Import(manager.Batch!.Id))SaveError();return;}
            var id=manager.Batch!.Id;
            if(MessageBox.Show(this,"已选择 "+dialog.Selected.Length+" 条。现在保存？选择“否”可让 Agent 在五分钟内引用本批次，再由你批准。","本机保存",
                MessageBoxButton.YesNo,MessageBoxImage.Question,MessageBoxResult.No)==MessageBoxResult.Yes&&!manager.Import(id))SaveError();
        }catch{Alert("文件无法读取。请选本地磁盘上不超过 512 KiB 的受支持文件。","知道了",()=>{});}
        finally{manager.Editing=false;PaintPage();}
    }
}
