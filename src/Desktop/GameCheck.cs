using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Automation;
using DshProxy.Runtime;

namespace DshProxy.Desktop;

public partial class Shell
{
    void CheckGameInstances(){
        if(!live||fixtureOnly||Nav.SelectedIndex!=3||watchStop==null)return;
        int generation=epoch;
        using var closing=CancellationTokenSource.CreateLinkedTokenSource(watchStop.Token);
        var panel=new StackPanel{Margin=new Thickness(22)};
        panel.Children.Add(Bold("检查指定程序的连接",20));
        panel.Children.Add(Small("新游戏无需登记。在任务管理器的“详细信息”中找到游戏的 PID。最多填 8 个，用空格分开，按输入顺序编号。"));
        var input=new TextBox{MaxLength=96,Margin=new Thickness(0,12,0,8)};
        AutomationProperties.SetName(input,"游戏进程编号");
        panel.Children.Add(input);
        var run=new Button{Content="检查一次",IsDefault=true,HorizontalAlignment=HorizontalAlignment.Left};
        panel.Children.Add(run);
        var result=Small("只检查本机已核验的代理入口。不会连接目标、修改设置或保存编号。");
        result.Margin=new Thickness(0,14,0,0);
        panel.Children.Add(result);
        var w=new Window{Owner=this,Title="游戏连接检查",Width=530,MaxHeight=560,SizeToContent=SizeToContent.Height,
            WindowStartupLocation=WindowStartupLocation.CenterOwner,ShowInTaskbar=false,Background=(Brush)FindResource("Panel"),
            Content=new ScrollViewer{Content=panel,VerticalScrollBarVisibility=ScrollBarVisibility.Auto}};
        w.Closed+=(_,_)=>closing.Cancel();
        run.Click+=async (_,_)=>{
            var ids=input.Text.Split([' ','，',',','\t'],StringSplitOptions.RemoveEmptyEntries);
            string[] args=[..ids.SelectMany(s=>new[]{"--pid",s}),"--known-mihomo"];
            if(ids.Any(s=>!s.All(char.IsAsciiDigit))||!GameProbe.TryCreate(args,out var request,out _)){
                result.Text="请填写 1 到 8 个不同的进程编号。";return;
            }
            input.Clear();run.IsEnabled=input.IsEnabled=false;
            result.Text="正在核对进程和双向连接…";
            var ct=closing.Token;
            try{
                var frame=await Task.Run(request!.Sample,ct);
                if(ct.IsCancellationRequested||generation!=epoch||!live||!w.IsVisible)return;
                result.Text=string.Join("\n\n",frame.At(Environment.TickCount64).Instances.Select(DescribeGame))+
                    "\n\nUDP 只能看到本机绑定。代理连接不代表已经转发，UU 接管情况未知。";
                // One expiry per click. No repeating timer or automatic refresh.
                int left=frame.RemainingMs(Environment.TickCount64);
                await Task.Delay(left,ct);
                result.Text="样本已过期。要再次检查，请重新核对当前进程编号。";
            }catch(OperationCanceledException)when(ct.IsCancellationRequested){}
            catch(Exception){result.Text="无法读取连接，结果未知。请稍后再试。";}
            finally{if(!ct.IsCancellationRequested)run.IsEnabled=input.IsEnabled=true;}
        };
        w.ShowDialog();
    }

    static string DescribeGame(GameInstance s){
        string label=$"程序 {s.Slot}  ·  ";
        if(s.State!="running")return label+(s.State switch{
            "exited"=>"程序已退出","reused"=>"该编号已被其他程序使用","expired"=>"样本已过期",_=>"无法核对进程，结果未知"});
        if(s.Reason=="excluded_role")return label+"属于平台、辅助程序或其他服务，无法确认游戏连接。";
        string Counts(SocketCounts x)=>$"TCP {x.TcpEstablished?.ToString()??"未知"}  /  UDP 绑定 {x.UdpBindings?.ToString()??"未知"}";
        return label+(s.ProxyEvidence=="matched"?"已连接本机代理入口":"未能确认代理连接，线路未知")+
            "\nIPv4   "+Counts(s.Ipv4)+"\nIPv6   "+Counts(s.Ipv6);
    }
}
