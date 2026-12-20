using DshProxy.Core;
using DshProxy.Runtime;
using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Media;
using System.Text;
namespace DshProxy.Desktop;

public partial class Shell
{
    bool fixtureOnly,showcaseGames;
    async Task<LiveSample> OfflineFrame(){
        if(!fixtureOnly)throw new InvalidOperationException();
        // Deliberately return one late result even if the previous session was canceled.
        await Task.Delay(75);
        DateTimeOffset at=new(2026,1,1,14,32,08,TimeSpan.Zero);
        Flow[] flows=showcaseGames?[
            new("游戏王 大师决斗","业务域名","本地直连","游戏会话规则","本地直连",Difference.Same,2){Code="MD",Game=GameId.MasterDuel,VerifiedGameBypass=true},
            new("边狱巴士","程序名推测","通用组","未核实","未知",Difference.Insufficient,1){Code="LIMBUS",Game=GameId.Limbus},
            new("战争雷霆","程序名推测","专用组","受保护业务","未知",Difference.Insufficient,1){Code="AI"},
            new("战争雷霆","业务域名","本地直连","游戏会话规则","本地直连",Difference.Same,1){Code="WT",Game=GameId.None}
        ]:[];
        return new(at,"模拟",false,null,new(at,"未知","未知","模拟 UU",[]){UuDetected=true},
            new(flows,[],[],[],0,0,0,0,showcaseGames?2:0),new(null,null,0,0,true),"",at){StampMs=Environment.TickCount64};
    }
    public async Task VerifyGame(bool pictures)
    {
        fixtureOnly=true;showcaseGames=pictures;
        Directory.CreateDirectory(captureDir);
        EnableTray(false);ShowInTaskbar=false;ShowActivated=false;
        WindowStartupLocation=WindowStartupLocation.Manual;Left=-24000;Top=-24000;
        Show();WaitForPaint();
        static void Ensure(bool ok){if(!ok)throw new InvalidDataException("游戏页隔离或资源验证失败");}
        async Task Frame(){
            for(int i=0;i<100 && latest==null;i++)await Task.Delay(30);
            Ensure(latest?.Local?.UuDetected==true && frames>=1 && activeSamplers==1 && live && !demo);
        }
        async Task Stop(){
            var ending=watchTask!;
            Change(Experience.Preview);
            await ending.WaitAsync(TimeSpan.FromSeconds(3));
            Ensure(activeSamplers==0 && latest==null && frames==0 && samples.Count==0 && !live && !demo &&
                playButtons.Count==0 && playback.Seconds==0 && game==-1 && !connected);
        }
        Change(Experience.Live);var late=watchTask!;
        Change(Experience.Demonstration);await late.WaitAsync(TimeSpan.FromSeconds(3));
        Ensure(demo && latest==null && frames==0 && activeSamplers==0);
        Change(Experience.Preview);
        if(!pictures){
            var lines=new List<string>{"轮次,阶段,秒,采样帧,整机CPU百分比,CPU毫秒,工作集MiB,私有MiB,进程写入字节,句柄,线程,采样任务,峰值"};
            var prev=Cost();
            void Take(int round,string label){
                var end=Cost();double wall=Stopwatch.GetElapsedTime(prev.Time,end.Time).TotalSeconds;
                double ms=(end.Cpu-prev.Cpu).TotalMilliseconds;
                lines.Add(FormattableString.Invariant($"{round},{label},{wall:F3},{end.Frames},{ms/10/wall/Environment.ProcessorCount:F3},{ms:F2},{end.Working:F2},{end.Private:F2},{end.Written-prev.Written},{end.Handles},{end.Threads},{end.Tasks},{peakSamplers}"));
                prev=end;
            }
            for(int i=1;i<=3;i++){
                Change(Experience.Demonstration);Change(Experience.Live);await Frame();
                Nav.SelectedIndex=3;WaitForPaint();await Task.Delay(2350);Take(i,"前台");
                WindowState=WindowState.Minimized;ToTray(this,new RoutedEventArgs());Ensure(Backgrounded);
                int before=frames;
                await Task.Delay(14700);
                Ensure(frames-before is >=1 and <=2);Take(i,"托盘");
                WindowState=WindowState.Normal;Show();WaitForPaint();Ensure(!Backgrounded);
                await Task.Delay(2250);Take(i,"恢复");
                await Stop();await Task.Delay(250);Take(i,"停止");
            }
            Ensure(peakSamplers==1 && activeSamplers==0);
            File.WriteAllLines(Path.Combine(captureDir,"cost.csv"),lines,Encoding.UTF8);
        } else {
            void Shot(string name){
                WaitForPaint();
                SaveScreen("game-"+name,VisualTreeHelper.GetDpi(Root));
            }
            void Click(GameAction action){
                var b=playButtons[action];Ensure(b.IsEnabled);
                Press(b);WaitForPaint();
            }
            Change(Experience.Live);await Frame();
            Nav.SelectedIndex=3;WaitForPaint();Ensure(playButtons.Count==0);
            var overview=GameCard.Overview(latest,Environment.TickCount64);
            Ensure(overview.Summary.Contains("2 款")&&overview.Facts.Any(x=>x.Value=="2 条命中"));
            Shot("process");
            Theme(true);Width=974;Height=735;WaitForPaint();
            Shot("multi-dark");Theme(false);Width=1130;Height=840;WaitForPaint();
            await Stop();
            Nav.SelectedIndex=3;WaitForPaint();
            Click(GameAction.Start);Click(GameAction.SwitchNode);
            Ensure(playback.State is {Game:"WT",Node:"B"});Shot("active");
            Click(GameAction.SwitchGame);Ensure(playback.State is {Game:"MD",Node:"A"});
            Click(GameAction.Cancel);Ensure(playback.Current.Relays.Count==0);
            Theme(true);Width=974;Height=735;WaitForPaint();
            Click(GameAction.Start);Click(GameAction.Crash);
            Ensure(playback.Current.Relays.Count==0 && playback.State.State==UuState.Exited);
            Shot("exit");
            Change(Experience.Demonstration);Ensure(playback.Seconds==0 && playButtons.Count==0);
            Change(Experience.Live);await Frame();await Stop();
        }
        Close();
    }
}
