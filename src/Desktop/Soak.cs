
using System.IO;
using System.Text;
using System.Windows;
using DshProxy.Runtime;

namespace DshProxy.Desktop;
public partial class Shell
{
    StreamWriter? costs;
    long nextCost;
    int issues,gaps;
    void RecordCost(LiveSample frame){
        if(costs==null)return;
        if(!frame.Ok)issues++;
        if(frame.Traffic?.Gap==true)gaps++;
        if(Environment.TickCount64<nextCost)return;
        SampleCost(Backgrounded?"tray":"foreground");
        nextCost=Environment.TickCount64+300000;
    }
    void SampleCost(string phase){
        if(costs==null)return;
        try{
            var now=Cost();
            costs.WriteLine(FormattableString.Invariant($"{DateTimeOffset.Now:O},{phase},{now.Frames},{issues},{gaps},{now.Working:F2},{now.Private:F2},{now.Handles},{now.Threads},{now.Cpu.TotalMilliseconds:F0},{now.Written},{now.Tasks},{peakSamplers}"));
            costs.Flush();
        }catch(IOException){
            try{costs.Dispose();}catch(IOException){}
            costs=null;Title="DshProxy  ·  性能记录中断，请检查磁盘空间";
        }
    }
    void FinishCost(){
        if(costs==null)return;
        SampleCost("stop-requested");
        try{costs?.Dispose();}catch(IOException){}
        costs=null;Title="DshProxy V2   ·   0.14.0";
    }
    public async Task RunSoak(TimeSpan duration){
        if(live)return;
        var name=Path.Combine(AppContext.BaseDirectory,$"resource-{DateTime.Now:yyyyMMdd-HHmmss}-{Guid.NewGuid():N}.csv");
        var writer=new StreamWriter(new FileStream(name,FileMode.CreateNew,FileAccess.Write,FileShare.Read),Encoding.UTF8);
        writer.WriteLine("Time,Phase,Samples,Errors,Breaks,WorkingMiB,PrivateMiB,Handles,Threads,TotalCpuMs,ProcessWriteBytes,ActiveSamplers,PeakSamplers");
        Change(Experience.Live);
        costs=writer;issues=gaps=0;nextCost=0;
        int session=epoch;
        Title="DshProxy  ·  资源长测中，停止观测或退出即可结束";
        SampleCost("begin");
        var ct=watchStop!.Token;
        try{await Task.Delay(duration,ct);}
        catch(OperationCanceledException){return;}
        if(live && epoch==session){
            var tail=watchTask!;
            Change(Experience.Preview);
            await tail;
        }
    }
    public async Task VerifySoak(){
        Left=-24000;Top=-24000;WindowStartupLocation=WindowStartupLocation.Manual;ShowInTaskbar=false;ShowActivated=false;
        EnableTray(false);Show();
        var task=RunSoak(TimeSpan.FromHours(24));
        await Task.Delay(4500);
        if(latest is not {Ok:true} || costs==null)throw new InvalidDataException();
        Change(Experience.Preview);
        await task.WaitAsync(TimeSpan.FromSeconds(5));
        await watchTask!.WaitAsync(TimeSpan.FromSeconds(5));
        if(activeSamplers!=0 || costs!=null || live)throw new InvalidDataException();
        await RunSoak(TimeSpan.FromSeconds(5));
        if(activeSamplers!=0 || costs!=null || live)throw new InvalidDataException();
        Close();
    }
}
