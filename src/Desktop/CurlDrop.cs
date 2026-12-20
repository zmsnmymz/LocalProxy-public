using System.IO;
using System.Text;
using System.Windows;
using DshProxy.Desktop.Proxy;

namespace DshProxy.Desktop;

public partial class Shell
{
    static string[] ReadCurlList(string path){
        var file=EngineFile.Local(path);
        if(!file.EndsWith(".txt",StringComparison.OrdinalIgnoreCase)||file[2..].Contains(':'))throw new InvalidDataException();
        string[] urls;
        using(var f=File.OpenRead(file)){
            if(f.Length is 0 or >34000)throw new InvalidDataException();
            using var input=new StreamReader(f,new UTF8Encoding(false,true),false);
            urls=input.ReadToEnd().TrimStart('\uFEFF').Replace("\r\n","\n").TrimEnd('\n').Split('\n');
        }
        return urls;
    }
    // Local interactive input only. No URL list over CLI, MCP or a registered handler.
    void AllowCurlList(FrameworkElement card){
        card.AllowDrop=true;
        card.ToolTip="将本机 HTTPS 地址清单（.txt，每行一个，最多 16 个）拖到这里，确认后由 Windows curl 一次处理。";
        card.Drop+=async (_,e)=>{
            e.Handled=true;
            try{
                if(manager.Lab||demo||live||leaving||synthetic||!manager.Attached||
                    e.Data.GetData(DataFormats.FileDrop,false) is not string[] {Length:1} files)
                    throw new InvalidDataException();
                var urls=ReadCurlList(files[0]);
                var plan=new Coordinator.CurlBatch(manager,urls);
                var preview=string.Join("\n",urls.Select((u,i)=>{
                    string route=plan.Route(i).Action switch{"native"=>"原生","general"=>"通用","dedicated"=>"AI 专用",_=>"拒绝"};
                    return $"{i+1}. {route}   {new Uri(u).IdnHost}";
                }));
                if(MessageBox.Show(this,$"只处理你检查过的公开链接。每项最多 20 MiB，不跟随跳转。切换、改规则或断开会停止整批。\n\n{preview}\n\n由 Windows curl 访问并保存到程序旁的 downloads 文件夹？",
                    "确认这批 HTTPS 请求",MessageBoxButton.YesNo,MessageBoxImage.Question,MessageBoxResult.No)!=MessageBoxResult.Yes)return;
                Footer.Text="curl 正在按清单顺序处理，断开可停止。";
                var r=await plan.Run();
                if(!leaving)Footer.Text=$"已保存 {r.Completed}/{urls.Length} 项 · downloads/{Path.GetFileName(r.Folder)} · 逐项查看 results.csv。";
            }catch(OperationCanceledException){Footer.Text="本批已停止，未确认的 .part 文件请勿使用。";}
            catch(LineFailure ex){Footer.Text=ex.Message;}
            catch{Footer.Text="未完成。请检查连接、版本、清单格式及直连域名冲突。未确认的 .part 文件请勿使用。";}
        };
    }
}
