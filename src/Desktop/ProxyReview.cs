using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using DshProxy.Core;
using DshProxy.Desktop.Proxy;
using static DshProxy.Desktop.Proxy.Wire;

namespace DshProxy.Desktop;
public partial class Shell
{
    static T TestControl<T>(DependencyObject root,string name) where T:FrameworkElement{
        T? Search(DependencyObject a){
            if(a is T found && found.Name==name)return found;
            for(int i=0;i<VisualTreeHelper.GetChildrenCount(a);i++)
                if(Search(VisualTreeHelper.GetChild(a,i)) is {} value)return value;
            return null;
        }
        return Search(root)??throw new InvalidDataException("Missing test control "+name);
    }
    void EnterForm(PersonalNode node,bool edit){
        Exception? fault=null;
        var b=TestControl<Button>(Extra,edit?"Edit0":"NewNode");
        var pending=Dispatcher.InvokeAsync(()=>{
            var w=Application.Current.Windows.OfType<NodeEditor>().Single();
            try{
                w.ShowActivated=false;w.Left=-24000;w.Top=-24000;w.UpdateLayout();
                foreach(var pair in new[]{("NodeName",node.Name),("Server",node.Server),("Port",node.Port.ToString()),("Sni",node.Sni)})
                    TestControl<TextBox>(w,pair.Item1).Text=pair.Item2;
                TestControl<PasswordBox>(w,"Auth").Password=node.Auth;TestControl<PasswordBox>(w,"Obfs").Password=node.Obfs;
                if(!edit){
                    var panel=(FrameworkElement)w.Content;panel.UpdateLayout();
                    var image=new RenderTargetBitmap((int)panel.ActualWidth,(int)panel.ActualHeight,96,96,PixelFormats.Pbgra32);
                    image.Render(panel);var png=new PngBitmapEncoder();png.Frames.Add(BitmapFrame.Create(image));
                    using var f=File.Create(Path.Combine(captureDir,"v05-form.png"));png.Save(f);
                }
                var save=TestControl<Button>(w,"SaveNode");save.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                Require(w.Result!=null);
            }catch(Exception ex){fault=ex;w.Close();}
        },DispatcherPriority.ApplicationIdle);
        b.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        if(fault!=null)throw fault;
        Require(pending.Status==DispatcherOperationStatus.Completed && personal.Any(n=>n.Name==node.Name&&n.Auth==node.Auth&&n.Sni==node.Sni));
    }
    static async Task IsClosed(EntryGate gate,TcpClient? held,CancellationToken ct){
        Require(Owner(gate.Port)==0);
        if(held!=null)try{Require(await held.GetStream().ReadAsync(new byte[1],ct)==0);}
        catch(Exception e)when(e is IOException or InvalidOperationException){}
        using var fresh=new TcpClient();
        try{await fresh.ConnectAsync(IPAddress.Loopback,gate.Port,ct);throw new InvalidDataException();}
        catch(SocketException){}
    }
    static async Task RequestDenied(EntryGate gate,string host,int expected,string? basic,CancellationToken ct){
        using var socket=await Connect(gate.Port,Environment.ProcessId,()=>true,ct);
        string auth=basic==null?"":"Proxy-Authorization: Basic "+basic+"\r\n";
        await Send(socket.GetStream(),$"CONNECT {host} HTTP/1.1\r\nHost: {host}\r\n{auth}\r\n",ct);
        Require((await Read(socket.GetStream(),ct,true)).Split(' ')[1]==expected.ToString());
    }
    internal async Task VerifyPersonal(string flag){
        string modeName=flag[6..];
        Directory.CreateDirectory(captureDir);
        using var report=new StreamWriter(Path.Combine(captureDir,modeName+".txt")){AutoFlush=true};
        void Log(string text)=>report.WriteLine(text);
        using var budget=new CancellationTokenSource(TimeSpan.FromSeconds(95));var ct=budget.Token;
        async Task Until(Func<bool> done){
            for(int i=0;i<850&&!done();i++)await Task.Delay(16,ct);
            Require(done());
        }
        bool measure=modeName=="cost";
        void Shot(string name){
            if(measure)return;
            WaitForPaint();SaveScreen("v05-"+name,VisualTreeHelper.GetDpi(Root));
        }
        EnableTray(false);ShowInTaskbar=false;ShowActivated=false;
        WindowStartupLocation=WindowStartupLocation.Manual;Left=-24500;Top=-24500;
        Show();Shot("home");
        Require(!link.Active&&!demo&&!live&&activeSamplers==0&&personal.Count==0);
        Log("OFFLINE 0.19.0 • no nodes, sampler=0, owned cores=0");
        if(modeName=="resume"){
            Require(interrupted);Log("PASS interrupted marker detected, no automatic start or deletion");Close();return;
        }
        if(modeName=="missing"){
            personal.Add(PersonalNode.Create("合成输入","line0.gateway.net","443","synthetic","line0.gateway.net",""));
            chosen=0;
            // No usable engine is permitted for this case.
            bool found=false;try{using var pin=EngineFile.PinFile(EngineFile.Default);found=true;}catch(LineFailure){}
            Require(!found);
            using var empty=new LoopStation();link.Station=empty;
            await link.Start(personal,chosen,false);
            Require(!link.Active && link.Message.Contains("内核") && OwnedCore.Running==0);
            Log("PASS invalid or absent binary blocked before process launch");Shot("missing");Close();return;
        }
        using var test=new LoopStation();
        link.Trace=Log;
        bool full=modeName=="test";
        try{
            Log("starting isolated server");
            await test.Add("A","",ct);Log("server A running, QUIC loopback ownership checked");
            if(full||measure){await test.Add("B","",ct);Log("server B running with Salamander, independent QUIC ownership checked");}
            test.Begin();link.Station=test;
            if(full){
                PaintPage();
                var a=test.Lines[0].Node;
                EnterForm(PersonalNode.Create("暂存节点",a.Server,a.Port.ToString(),a.Auth,a.Sni,""),false);
                EnterForm(a,true);EnterForm(test.Lines[1].Node,false);
                Require(personal.Count==2 && chosen==1);
                Nav.SelectedIndex=1;WaitForPaint();Shot("nodes");
                Press(TestControl<Button>(Extra,"Line0"));await Until(()=>chosen==0);
                Nav.SelectedIndex=0;Log("PASS WPF add, edit, add B, select A");
            }else{personal.AddRange(test.Lines.Select(n=>n.Node));chosen=0;}
            PaintPage();
            async Task PressStart(){
                int previous=link.Serial;
                Press(Power);await Until(()=>link.Serial>previous&&!link.Busy);
                Log($"connect result={link.Current}, detail={link.Message}, receipt={test.Last} hits={test.Hits}");
                Require(link.Current==chosen);
            }
            async Task Switch(int next,Inject loss=Inject.None){
                link.Fault=loss;
                int prior=link.Serial;
                Nav.SelectedIndex=1;WaitForPaint();
                Press(TestControl<Button>(Extra,"Line"+next));
                await Until(()=>link.Serial>prior&&!link.Busy);
                Log($"switch {loss} confirmed={link.Current} receipt={test.Last} hits={test.Hits} detail={link.Message}");
            }
            if(measure){
                using var desktop=Process.GetCurrentProcess();
                for(int round=1;round<=3;round++){
                    desktop.Refresh();var cpu=desktop.TotalProcessorTime;int handles=desktop.HandleCount;
                    var sw=Stopwatch.StartNew();
                    chosen=0;await PressStart();var current=link.Gateway!;
                    using var child=Process.GetProcessById(link.Core!.OwnerProcess.Pid);
                    await Switch(1);Require(link.Current==1);
                    await Switch(0);Require(link.Current==0);
                    child.Refresh();var rss=child.WorkingSet64;var kernelTime=child.TotalProcessorTime;
                    await link.Stop();await IsClosed(current,null,ct);desktop.Refresh();sw.Stop();
                    Require(link.Clean && activeSamplers==0 && OwnedCore.Running==2 && child.HasExited);
                    Log($"MEASURE round={round} elapsedMs={sw.ElapsedMilliseconds} desktopCPUms={(desktop.TotalProcessorTime-cpu).TotalMilliseconds:F1} desktopMiB={desktop.WorkingSet64/1048576d:F2} privateMiB={desktop.PrivateMemorySize64/1048576d:F2} handles={handles}->{desktop.HandleCount} clientKernelCPUms={kernelTime.TotalMilliseconds:F1} clientKernelMiB={rss/1048576d:F2} sampler=0 clientKernel=0 listen=0 fixtures=2");
                }
                Close();return;
            }
            await PressStart();
            Shot("connected");
            var gate=link.Gateway!;
            Log("independent client "+await test.Separate(gate,0,ct));
            using var held=await gate.Probe(ct);
            Log("held "+await test.Exchange(held,0,ct));
            if(modeName=="exit"){
                var closed=new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                Closed+=(_,_)=>closed.TrySetResult();
                Close();await closed.Task.WaitAsync(ct);
                await IsClosed(gate,held,ct);Require(link.Clean && !link.Active && personal.Count==0);
                Log("PASS closing active window revokes gateway and clears nodes");return;
            }
            if(modeName=="crash"){
                Log($"CRASH pid={Environment.ProcessId} core={link.Core!.OwnerProcess.Pid} server={test.Pid(0)} entry={gate.Port} inside={link.Core.Tunnel} control={link.Core.Control} remote={test.Port} udp={test.Udp[0]}");
                using var self=Process.GetCurrentProcess();self.Kill();return;
            }
            if(full){
                var old=link.Core!;
                int hits=test.Hits;
                await RequestDenied(gate,gate.Target,407,null,ct);
                await RequestDenied(gate,gate.Target,407,"YmFk",ct);
                foreach(var h in new[]{"chatgpt.com:443","api.openai.com:443","auth0.com:443","cdn.oaistatic.com:443","127.0.0.1:443","localhost:443","site.net:80"}){
                    Require(!EntryGate.Allowed(h));await RequestDenied(gate,h,403,gate.Basic,ct);
                }
                Require(EntryGate.Allowed("www.example.net:443")&&hits==test.Hits);
                Log("PASS missing/bad credentials 407, protected domains / IP / wrong port 403; no target request");
                ToTray(this,new RoutedEventArgs());Require(!IsVisible && tray!.Text.Contains(gate.Port.ToString()));
                Show();Require(link.Active&&!DemoButton.IsEnabled&&!LiveButton.IsEnabled);
                Change(Experience.Demonstration);Change(Experience.Live);Require(!live&&!demo&&activeSamplers==0);PaintPage();
                int beforeCount=personal.Count;RemoveNode(0);Require(personal.Count==beforeCount);
                Log("PASS tray restore, active delete and mode change refused");
                await Switch(1);Require(link.Current==1 && link.Gateway==gate);
                Log("independent client "+await test.Separate(gate,1,ct));
                Log("pre-switch stream "+await test.Exchange(held,0,ct));
                Shot("connected-b");
                await Switch(0);Require(link.Current==0 && link.Core==old);
                Log("independent client back "+await test.Separate(gate,0,ct));
                foreach(var failure in new[]{Inject.LostSelection,Inject.LostTarget}){
                    int before=test.Hits;
                    await Switch(1,failure);Require(link.Current==0&&link.Message.Contains("恢复")&&test.Hits==before+(failure==Inject.LostTarget?2:1));
                    Log("compensated new client "+await test.Separate(gate,0,ct));
                    Shot("recovered");
                }
            }
            Press(Power);await Until(()=>!link.Active);
            Require(link.Clean);
            await IsClosed(gate,held,ct);
            Log("PASS disconnected: old tunnel closed, new refused, no client core, all three TCP ports free");
            Shot("stopped");
            if(full){
                chosen=0;int readyHits=test.Hits;
                await link.Start(personal,0,false);
                Require(link.Ready==0&&link.Current==-1&&link.Gateway!.Open&&test.Hits==readyHits&&link.Stage.Contains("待验证"));
                Log("PASS user-initiated start only: readback=0, no probe, no claimed path");
                Shot("ready");await link.Start(personal,0,true);Require(link.Current==0);
                var second=link.Gateway!;
                await RequestDenied(second,second.Target,407,gate.Basic,ct);
                Log("PASS previous credential cannot access next session");
                await Switch(1,Inject.LostBoth);
                Require(!link.Active&&link.Clean&&link.Current==-1);await IsClosed(second,null,ct);Shot("failed");
                Log("PASS missing target receipt and missing compensation receipt stopped both");
                link.Delay=new();link.Fault=Inject.BeforeSelect;
                var pending=link.Start(personal,0,true);
                await Until(()=>link.Stage=="正在选择线路");
                int stamp=link.Serial;
                await link.Start(personal,1,true);Require(link.Serial==stamp&&OwnedCore.Running==3);
                await Task.WhenAll(link.Stop(),pending);
                Require(!link.Active&&link.Clean);
                Log("PASS repeated start ignored, cancel before selection");
                chosen=0;await PressStart();
                link.Delay=new();link.Fault=Inject.LateProof;
                pending=link.Start(personal,1,true);
                await Until(()=>link.Stage=="等待迟到的验证结果");
                var ending=link.Stop();link.Delay.TrySetResult();await Task.WhenAll(ending,pending);
                Require(!link.Active&&link.Current==-1&&link.Clean);
                Log("PASS late proof suppressed after disconnect");
                chosen=0;await PressStart();
                var dead=link.Gateway!;link.Core!.OwnerProcess.ForceExitForTest();await Until(()=>!link.Active);
                await IsClosed(dead,null,ct);
                Require(link.Clean && OwnedCore.Running==2 && link.Message.Contains("意外退出"));
                Log("PASS owned kernel exit detected, no restart");
                using(var imposter=Listener()){
                    int port=Number(imposter);bool rejected=false;
                    try{using var s=await Connect(port,test.Pid(0),()=>true,ct);}catch(UnauthorizedAccessException){rejected=true;}
                    Require(rejected && !imposter.Pending() && Owner(port)==Environment.ProcessId);
                    int lookups=0;
                    foreach(int p in new[]{9090,10809,18080,8896,8764}){
                        try{Allow(p,p,()=>{lookups++;return true;});throw new InvalidDataException();}
                        catch(UnauthorizedAccessException){}
                    }
                    Require(lookups==0);
                    Log("PASS occupied listener not written or stopped; 5 reserved ports blocked before lookup");
                }
                Nav.SelectedIndex=1;WaitForPaint();
                Press(TestControl<Button>(Extra,"Remove1"));await Until(()=>NoticeBar.IsVisible);
                Press(NoticeAction);await Until(()=>personal.Count==1);
                Log("PASS WPF inactive deletion");
                Nav.SelectedIndex=0;Theme(true);Width=890;Height=620;Shot("compact-dark");Theme(false);Width=1130;Height=790;
                using(var competing=new Mutex(true,@"Local\DshProxyV2.Fixture."+Environment.ProcessId,out var first)){
                    using var other=new Mutex(true,@"Local\DshProxyV2.Fixture."+Environment.ProcessId,out var next);
                    Require(first&&!next);
                    Log("PASS separate single-instance test mutex refuses a second owner");
                }
                foreach(string error in new[]{"password","name","expired","trust","missing"}){
                    using var bad=new LoopStation();
                    Log("testing "+error);
                    if(error=="missing"){
                        try{await bad.Add("A",error,ct);}catch(LineFailure){Log("PASS missing certificate blocked at startup");continue;}
                    }else await bad.Add("A",error,ct);
                    bad.Begin();var wrong=new Connection{Station=bad,Trace=Log};
                    try{
                        await wrong.Start([bad.Lines[0].Node],0,true);
                        Require(!wrong.Active&&wrong.Clean&&bad.Hits==0 && wrong.Current==-1);
                        Log($"PASS negative {error} hit=0 entry=closed");
                    }finally{await wrong.Stop();}
                    bad.Dispose();Require(bad.Clean);
                }
            }
        }finally{
            await link.Stop();test.Dispose();Log($"released clean={link.Clean} station={test.Clean} children={OwnedCore.Running}");
        }
        Require(test.Clean&&link.Clean&&OwnedCore.Running==0);Close();
    }
}
