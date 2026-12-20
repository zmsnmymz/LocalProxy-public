using DshProxy.Desktop.Proxy;

namespace DshProxy.Desktop;
public partial class Shell
{
    static string EdgeHint(string? issue)=>issue switch{
        "version_unsupported"=>"此 Edge 版本尚未核验。当前支持 "+DshProxy.Core.EdgePair.Supported+"。请等待兼容更新。",
        "executable_missing" or "library_missing"=>"没有找到整套 Edge 文件。请先确认 Edge 已安装并完成更新。",
        "library_version" or "executable_hash" or "library_hash"=>"Edge 文件与已核验版本不匹配，已停止启动。请确认更新完成后再试。",
        "executable_unreadable" or "library_unreadable"=>"暂时无法读取 Edge 安装文件。请在更新结束后重试。",
        "profile_create" or "profile_path"=>"无法创建临时浏览资料。请确认本程序所在目录可写且位于本地磁盘。",
        "cleanup_unconfirmed" or "drain_unconfirmed"=>"未能确认上次窗口或临时资料已清理。请先确认独立窗口已关闭。",
        "listener" or "entry_setup"=>"无法使用独立入口。请确认 V2 仍已连接后再试。",
        "process_exit" or "early_exit"=>"浏览器进程已提前退出，已撤销本次接入。可以重新打开独立窗口。",
        "assign_job" or "query_image" or "image_mismatch"=>"无法确认浏览器归属，已停止接入。请检查 Edge 安装和本机程序限制。",
        "create_process" or "resume_process" or "process_setup"=>"Windows 未能启动独立进程。请检查 Edge 能否正常运行。",
        _=>"仅此窗口使用代理。无需输入代理密码，日常浏览器设置不变。"
    };
    void EdgeCard(EntryGate gate){
        var current=gate.Edge;
        if(current!=null){
            var card=Card("独立 Edge",current.State switch{
                "starting"=>"正在等待这个窗口的网络进程。若看不到起始页，请关闭独立窗口后重试。",
                "closing"=>"正在收回本次授权并关闭独立窗口。",
                _=>"已识别独立窗口的网络进程。网站是否打开请以浏览器为准。\n断开连接或退出本程序会关闭这个窗口，请先保存网页内容。"
            });
            var stop=Add(card,"关闭独立 Edge",async ()=>{
                if(gate==link.Gateway&&current==gate.Edge)await link.CloseEdge();
            });
            stop.IsEnabled=current.State!="closing";stop.Name="CloseEdge";
            return;
        }
        string hint=EdgeHint(link.EdgeIssue);
        var start=Card("独立浏览窗口",hint);
        var button=Add(start,"打开独立 Edge",()=>{
            var generation=manager.Generation;var version=manager.Version;
            Alert("仅授权本次独立 Edge，包括此窗口发起的后台请求。只支持 HTTPS，使用临时资料。断开、撤销或退出会关闭窗口，请先保存内容。",
                "同意并打开",async ()=>{
                if(manager.Lab||synthetic||live||demo||leaving||manager.Editing||manager.Busy||
                    gate!=link.Gateway||gate.Edge!=null||generation!=manager.Generation||version!=manager.Version||
                    !manager.CanManage()||manager.Store?.Blocked!=false||link.Layout?.Policy!=manager.Policy||gate.Blocks!=manager.Rules){
                    Alert("当前连接或规则已变化，请回到首页重新选择。","知道了",()=>{});return;
                }
                try{await link.OpenEdge(false);}
                catch{Alert(EdgeHint(link.EdgeIssue??"entry_setup"),"知道了",()=>{});}
            });
        });
        button.Name="OpenEdge";button.IsEnabled=!manager.Busy&&!manager.Editing&&manager.Store?.Blocked==false;
    }
}
