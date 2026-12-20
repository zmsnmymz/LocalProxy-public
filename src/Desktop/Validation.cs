using System.IO;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Controls;
using System.Windows.Automation.Peers;
using System.Windows.Automation.Provider;
using System.Windows.Threading;

namespace DshProxy.Desktop;

public partial class Shell
{
    static void Press(Button button)
    {
        var p=new ButtonAutomationPeer(button);
        ((IInvokeProvider)p).Invoke();
    }
    readonly string captureDir=Path.Combine(AppContext.BaseDirectory,"smoke");
    void WaitForPaint()
    {
        Root.UpdateLayout();
        Dispatcher.Invoke(()=>{},DispatcherPriority.ApplicationIdle);
        Root.UpdateLayout();
    }
    void CheckProductLabels(){
        var expected=System.Diagnostics.FileVersionInfo.GetVersionInfo(typeof(Shell).Assembly.Location).ProductVersion?.Split('+')[0];
        if(string.IsNullOrWhiteSpace(expected)||Title!="DshProxy V2   ·   "+expected||
            ProductLabel.Text!="DshProxy  ·  "+expected||ProductVersion!=expected)
            throw new InvalidDataException("窗口、侧栏与程序产品版本不一致");
    }
    public void ValidateScreens()
    {
        Directory.CreateDirectory(captureDir);
        EnableTray(false);
        if(tray?.ContextMenuStrip?.Items.Count!=3) throw new InvalidDataException("托盘菜单");
        Left=-24000;Top=-24000;WindowStartupLocation=WindowStartupLocation.Manual;ShowInTaskbar=false;ShowActivated=false;
        Show();
        WaitForPaint();
        CheckProductLabels();
        var dpi=VisualTreeHelper.GetDpi(Root);
        SaveScreen("preview",dpi);
        if(demo || connected || PowerText.Text!="连接" || Ping.Text!="—")throw new InvalidDataException("预览值错误");
        Press(Power);WaitForPaint();
        if(demo || NoticeBar.Visibility!=Visibility.Visible)throw new InvalidDataException("演示应先告知");
        Press(DemoButton);WaitForPaint();
        if(!demo || !connected)throw new InvalidDataException("演示开关失败");
        SaveScreen("demo",dpi);
        Press(Power);WaitForPaint();
        if(connected)throw new InvalidDataException("断开失败");
        Press(Power);WaitForPaint();
        Press(SelectNode);WaitForPaint();
        if(Nav.SelectedIndex!=1)throw new InvalidDataException("节点入口失败");
        SaveScreen("nodes",dpi);
        Button Match(Panel parent,string name)
        {
            Button? Search(DependencyObject obj)
            {
                if(obj is Button b && System.Windows.Automation.AutomationProperties.GetName(b).StartsWith(name,StringComparison.Ordinal))return b;
                for(int n=0;n<VisualTreeHelper.GetChildrenCount(obj);n++)
                    if(Search(VisualTreeHelper.GetChild(obj,n)) is {} found)return found;
                return null;
            }
            return Search(parent)??throw new InvalidDataException("找不到按钮 "+name);
        }
        Press(Match(Extra,"香港"));WaitForPaint();
        if(node!=1)throw new InvalidDataException("切换未生效");
        foreach(var i in Enumerable.Range(0,6)){
            Nav.SelectedIndex=i;WaitForPaint();
            if(i>0 && Heading.Text!=headings[i])throw new InvalidDataException("导航失败");
            if(i==2){Press(Match(Extra,"Steam"));WaitForPaint();if(preferences["Steam"]!=1)throw new InvalidDataException("分流");SaveScreen("split",dpi);}
            if(i==3){Press(Match(Extra,"战争雷霆"));WaitForPaint();if(game!=0)throw new InvalidDataException("游戏");SaveScreen("games",dpi);}
            if(i==4){Press(Match(Extra,"我的手机"));WaitForPaint();if(!share.Enabled)throw new InvalidDataException("设备");SaveScreen("devices",dpi);}
            if(i==5) SaveScreen("settings",dpi);
        }
        Theme(true);Nav.SelectedIndex=0;WaitForPaint();
        SaveScreen("demo-dark",dpi);
        Press(DemoButton);WaitForPaint();
        if(connected || demo || game!=-1 || share.Enabled) throw new InvalidDataException("未完全退出演示");
        SaveScreen("preview-dark",dpi);
        for(int i=0;i<7;i++){OpenTool(i);WaitForPaint();}
        OpenTool(0);CycleMode(this,new RoutedEventArgs());CycleFault(this,new RoutedEventArgs());
        if(ResultLine.Text!="阻断")throw new InvalidDataException("严格模式故障回退错误");
        Target.Text="api.openai.com";WaitForPaint();
        SaveScreen("expert-dark",dpi);
        Detail.IsExpanded=true;WaitForPaint();Scroll.ScrollToVerticalOffset(195);WaitForPaint();SaveScreen("details",dpi);Detail.IsExpanded=false;
        Theme(false);WaitForPaint();SaveScreen("expert",dpi);
        professional=false;ProButton.Visibility=Visibility.Collapsed;Nav.SelectedIndex=0;Width=885;Height=635;WaitForPaint();
        SaveScreen("compact",dpi);
        Width=1340;Height=890;WaitForPaint();
        SaveScreen("large",dpi);
        // WPF's own layout and bitmap renderer at virtual DPIs. The OS setting is never changed.
        Hide();Content=null;
        foreach(var z in new[]{1.25,1.50}){
            var factor=new DpiScale(z,z);
            var isolated=new Shell{Width=1440/z,Height=960/z};
            isolated.Content=null;
            isolated.Adapt();
            var raw=isolated.Root;
            VisualTreeHelper.SetRootDpi(raw,factor);
            double width=1440/z, height=960/z;
            raw.Width=width;raw.Height=height;
            raw.Measure(new Size(width,height));
            raw.Arrange(new Rect(0,0,width,height));raw.UpdateLayout();
            if(Math.Abs(raw.ActualWidth-width)>1 || Math.Abs(VisualTreeHelper.GetDpi(raw).DpiScaleX-z)>.001)
                throw new InvalidDataException($"DPI {raw.ActualWidth}/{VisualTreeHelper.GetDpi(raw).DpiScaleX}");
            isolated.SaveScreen("dpi-"+(int)(z*100),factor);
            isolated.Close();
        }
        File.WriteAllText(Path.Combine(captureDir,"ok.txt"),$"Native WPF {dpi.PixelsPerInchX:0} DPI. 6 main, 7 professional views. Tray menu constructed invisibly. Clicks, themes, sizes, renderer 120 and 144 DPI.");
        Close();
    }
    void SaveScreen(string label,DpiScale dpi)
    {
        var width=(int)Math.Round(Root.ActualWidth*dpi.DpiScaleX);
        var height=(int)Math.Round(Root.ActualHeight*dpi.DpiScaleY);
        if(width<720 || height<440)throw new InvalidDataException($"unexpected {label} {width} x {height}");
        var target=new RenderTargetBitmap(width,height,dpi.PixelsPerInchX,dpi.PixelsPerInchY,PixelFormats.Pbgra32);
        target.Render(Root);
        var png=new PngBitmapEncoder();
        png.Frames.Add(BitmapFrame.Create(target));
        using var file=File.Create(Path.Combine(captureDir,label+".png"));
        png.Save(file);
    }
}
