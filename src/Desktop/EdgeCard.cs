using DshProxy.Desktop.Proxy;

namespace DshProxy.Desktop;
public partial class Shell
{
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
        string hint=link.EdgeIssue switch{
            "launch_failed"=>"未能启动。请确认安装的是已核对的 Edge "+EdgeProcess.Version+"，并检查程序目录能否写入。",
            "cleanup_unconfirmed" or "drain_unconfirmed"=>"未能确认上次窗口或临时资料已清理。请先确认独立窗口已关闭。",
            "listener"=>"独立入口已停止。请重新打开窗口。",
            "process_exit"=>"浏览器进程异常退出，已撤销本次接入。可以重新打开独立窗口。",
            _=>"仅此窗口使用代理。无需输入代理密码，日常浏览器设置不变。"
        };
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
                catch{Alert("无法启动独立窗口。请检查 Edge 版本和本地写入权限。其他应用的代理仍按原设置运行。","知道了",()=>{});}
            });
        });
        button.Name="OpenEdge";button.IsEnabled=!manager.Busy&&!manager.Editing&&manager.Store?.Blocked==false;
    }
}
