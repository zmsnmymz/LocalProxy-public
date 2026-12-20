using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Automation;
using DshProxy.Core;
using DshProxy.Runtime;
namespace DshProxy.Desktop;

public partial class Shell
{
    GamePlayback playback=new();
    readonly Dictionary<GameAction,Button> playButtons=[];
    void GamePanel(GameCard info,bool replay)
    {
        var panel=new StackPanel();
        Extra.Children.Add(new Border{Style=(Style)FindResource("Card"),Child=panel});
        var hero=new DockPanel();
        var icon=!replay?Tile("pad","#236E73",45):info.Title.StartsWith("游戏王",StringComparison.Ordinal)?Tile("cards","#7050AE",45):Tile("plane","#A25E21",45);
        DockPanel.SetDock(icon,Dock.Left);hero.Children.Add(icon);
        var heading=new StackPanel();
        var tag=Bold((replay?"模拟回放":fixtureOnly?"合成验证 · 只读界面":"只读观测")+"    /    "+info.Title,13);
        tag.SetResourceReference(TextBlock.ForegroundProperty,"Green");
        heading.Children.Add(tag);
        var title=Bold(info.Summary,21);
        title.Margin=new Thickness(0,4,0,0);heading.Children.Add(title);
        hero.Children.Add(heading);panel.Children.Add(hero);
        var intro=Small(info.Hint);intro.Margin=new Thickness(0,10,0,4);panel.Children.Add(intro);
        if(replay){
            var bar=new WrapPanel{Margin=new Thickness(0,10,0,0)};
            panel.Children.Add(bar);playButtons.Clear();
            bool running=playback.State.State==UuState.Active;
            void ActionButton(GameAction action,string label,bool enabled,bool primary=false){
                var b=Quick(bar,label,()=>{
                    if(live || demo || Nav.SelectedIndex!=3 || !bar.IsLoaded)return;
                    playback.Apply(action);PaintPage();
                },primary);
                AutomationProperties.SetName(b,"模拟"+label);
                b.IsEnabled=enabled;
                if(!enabled){b.ToolTip=running?"请先取消本次模拟":"请先开始模拟";ToolTipService.SetShowOnDisabled(b,true);}
                playButtons[action]=b;
            }
            ActionButton(GameAction.Start,"开始战雷",!running,!running);
            ActionButton(GameAction.SwitchNode,"切换节点",running,running);
            ActionButton(GameAction.SwitchGame,playback.State.Game=="MD"?"切到战雷":"切到大师决斗",running);
            ActionButton(GameAction.Cancel,"取消加速",running);
            ActionButton(GameAction.Crash,"异常退出",running);
        }
        foreach(var f in info.Facts){
            panel.Children.Add(new Border{Height=1,Background=(Brush)FindResource("Line"),Margin=new Thickness(0,11,0,11)});
            var row=new Grid();
            row.ColumnDefinitions.Add(new(){Width=new GridLength(101)});
            row.ColumnDefinitions.Add(new(){Width=new GridLength(94)});
            row.ColumnDefinitions.Add(new());
            row.ColumnDefinitions.Add(new(){Width=new GridLength(100)});
            var name=Bold(f.Name,14);name.VerticalAlignment=VerticalAlignment.Center;row.Children.Add(name);
            var value=Bold(f.Value,14);value.VerticalAlignment=VerticalAlignment.Center;
            value.SetResourceReference(TextBlock.ForegroundProperty,f.Supported?"Green":"Note");
            Grid.SetColumn(value,1);row.Children.Add(value);
            var hint=Small(f.Detail);hint.VerticalAlignment=VerticalAlignment.Center;hint.Margin=new Thickness(0,0,10,0);
            Grid.SetColumn(hint,2);row.Children.Add(hint);
            var time=Small(f.Source+"\n"+f.Stamp);
            time.TextAlignment=TextAlignment.Right;time.FontSize=12;time.LineHeight=18;
            Grid.SetColumn(time,3);row.Children.Add(time);panel.Children.Add(row);
        }
        if(!replay){
            var check=Add(panel,"按进程检查",CheckGameInstances);
            check.IsEnabled=!fixtureOnly;
            if(fixtureOnly){check.ToolTip="合成演练不会读取电脑进程";ToolTipService.SetShowOnDisabled(check,true);}
            return;
        }
        var p=Card("模拟中，哪些连接仍受保护？","ChatGPT 和 Codex 的专用线路不可用时，模拟策略会阻止直连。Steam 商店、社区和登录保留各自的设置，游戏下载单独处理。手机不接收电脑的临时规则。");
        if(playback.State.State==UuState.Exited)
            p.Children.Add(Small("隔离实测中，手动清除规则后新连接恢复，已有连接仍沿用旧线路。"));
    }
}
