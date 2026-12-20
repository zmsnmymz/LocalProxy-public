using System.Runtime.Versioning;
using System.Text.Json;
using System.Text.Json.Nodes;
using DshProxy.Runtime;
using DshProxy.Core;

namespace DshProxy.Cli;

[SupportedOSPlatform("windows")]
internal static class Manage
{
    static readonly (string Method,string Name,string Summary,string Keys,string Required)[] Methods=[
        ("status","status","读取 V2 实例、组选择、版本和可恢复版本。不会启动桌面。","",""),
        ("nodes","list_nodes","只返回安全编号、分组、信任范围和导入摘要。","",""),
        ("explain","explain_route","分别解释显式入口及 application 自愿 HTTPS 客户端的新连接决策。native 只表示该客户端选择原生套接字。不会访问目标，不能推断其他应用或 UU 接管。","domain","domain"),
        ("metrics","get_metrics","本次 V2 入口活动隧道和采样，缺证返回未知。","",""),
        ("plan","preview_changes","生成有期限的单动作预览。动作 select、deny、remove、connect、disconnect、rollback、probe、compare、download、import。download 仅单个通用节点，path=kernel（默认，指定候选）或 entry（已验证的当前应用认证入口），family 为 IPv4 或 IPv6，sample 为 1MB（默认）或 20MB。必须在桌面批准。","version action group node other family sample path domain kind revision batch","version action"),
        ("apply","apply_changes","按批准计划号提交一次。重试使用原 requestId。","plan","plan requestId"),
        ("probe","probe_nodes","仅执行已批准的 probe、compare 或 download。失败时检查 data.probe.samples。download 可附 path 核对已批准路径，不能改变路径。比较取两个通用节点，各一次，保持选择。","plan path","plan requestId"),
        ("operation","operation","用写操作的 requestId 查询执行结果。","operation","operation"),
        ("rollback","rollback","只执行受授权的 rollback 计划并生成新版本。","plan","plan requestId")
    ];
    static string[] Keys(string s)=>s.Split(' ',StringSplitOptions.RemoveEmptyEntries);
    static string Tools()=>Request.Json(Methods.Select(m=>new {
        name="dshproxy_"+m.Name,description=m.Summary,
        inputSchema=new{type="object",additionalProperties=false,required=Keys(m.Required),
            properties=Keys(m.Keys+" requestId").ToDictionary(k=>k,k=>k is "version" or "revision"?
                (object)new{type="integer",minimum=0}:k=="path"?new{type="string",@enum=new[]{"kernel","entry"}}:new{type="string",maxLength=k=="domain"?253:48})}
    }).ToArray());

    public static async Task<int> Run(string[] args){
        bool lab=args.Contains("--lab");
        bool bridge=string.Equals(Path.GetFileName(Environment.ProcessPath),"DshProxy.Mcp.exe",StringComparison.OrdinalIgnoreCase);
        var rest=args.Where(x=>x!="--lab"&&x!="--json").ToArray();
        if(bridge){
            if(rest.Length!=0)return 2;
            return await McpCodec.Serve(Tools(),(name,json)=>Invoke(name,json,true,lab));
        }
        if(rest.Length<2){Console.WriteLine("v2 status | nodes | metrics | explain | plan | apply | operation | probe | rollback | tools | rescue  [--json]");return 2;}
        if(rest[1]=="tools"){Console.WriteLine(Tools());return 0;}
        if(rest[1]=="rescue" && rest.Length is 2 or 3){
            var action=rest.ElementAtOrDefault(2)??"inspect";
            var response=await Rescue(action,lab);
            Console.WriteLine(response);return JsonSerializer.Deserialize<JsonElement>(response).GetProperty("ok").GetBoolean()?0:2;
        }
        string result;
        try{
            var body=new JsonObject();
            for(int i=2;i<rest.Length;i+=2){
                if(!rest[i].StartsWith("--")||i+1==rest.Length)throw new FormatException();
                var k=rest[i][2..];
                body.Add(k,k is "version" or "revision"?JsonValue.Create(int.Parse(rest[i+1])):JsonValue.Create(rest[i+1]));
            }
            result=await Invoke(rest[1],body.ToJsonString(),false,lab);
        }catch{result=Request.Fail(new("bad",Request.Id()),"invalid");}
        using var doc=JsonDocument.Parse(result);var r=doc.RootElement;
        if(args.Contains("--json")) Console.WriteLine(result);
        else {
            string code=r.GetProperty("code").GetString()!;
            Console.WriteLine(code switch{
                "not_running"=>"桌面未运行。可用 v2 rescue 查看本机恢复选项。",
                "denied"=>"请在桌面的 Agent 权限中核对本次操作。",
                "conflict"=>"版本已变化，请重新预览。",
                "compensated"=>"切换未完成，已复核并恢复原线路。",
                "general_unavailable"=>"通用组暂停，AI 专用组可用。请批准选择另一条通用线路。",
                "recovery_failed"=>"无法确认原线路，本次入口已关闭。",
                _=>$"V2 · 版本 {r.GetProperty("version")} · {code}"
            });
            var data=r.GetProperty("data");
            if(data.ValueKind==JsonValueKind.Object)Describe(rest[1],data);
        }
        return r.GetProperty("ok").GetBoolean()?0:2;
    }
    static void Describe(string method,JsonElement data){
        static string Get(JsonElement d,string k)=>d.TryGetProperty(k,out var v)&&v.ValueKind!=JsonValueKind.Null?v.ToString():"未知";
        string V(string k)=>Get(data,k);
        if(method=="status"){
            var paths=data.GetProperty("paths");
            Console.WriteLine(paths.GetProperty("listening").GetBoolean()?"本机端口正在监听 "+V("entry"):"未确认本机监听");
            foreach(var name in new[]{"general","dedicated"}){
                var group=paths.GetProperty(name);
                string probe=Get(group,"target") switch{"recent"=>"近期探测成功","stale"=>"探测已过期",_=>"暂无探测证据"};
                Console.WriteLine((name=="general"?"普通入口":"AI 入口")+(group.GetProperty("accepting").GetBoolean()?"开放":"暂停")+" · "+probe+" · "+PathEvidence.Describe(Get(group,"traffic")));
            }
            Console.WriteLine($"通用组 {V("general")}，AI 专用组 {V("dedicated")}，通用组最近验证 {V("verifiedAt")}");
            if(V("failureScope")=="general")Console.WriteLine("通用新流暂停，AI 专用组保持，需另选通用线路。");
            var standard=data.GetProperty("standard");
            if(Get(standard,"transport")=="https")
                Console.WriteLine("自动分流使用 HTTPS 代理。应用须校验证书并固定公钥，重开桌面后更新证书、公钥与密码。");
            else if(Get(standard,"transport")=="http")
                Console.WriteLine("普通自动分流无法验证入口，重开后需重新授权。");
            if(Get(standard,"state")=="suspended")Console.WriteLine("授权已暂停，仅原桌面和原应用可在相同固定端口恢复。");
            Console.WriteLine("使用普通 HTTP 代理时，请先关闭接入应用或清除代理设置，再断开或退出。");
            Console.WriteLine($"最近结果 {V("last")}，仅统计使用 V2 入口的连接。");
        }else if(method=="nodes"){
            foreach(var item in data.GetProperty("nodes").EnumerateArray())
                Console.WriteLine($"{Get(item,"id")}  {(Get(item,"group")=="general"?"通用":"AI 专用")}  {(Get(item,"scope")=="device"?"本机保存":"仅本次")}");
            if(data.GetProperty("import").ValueKind==JsonValueKind.Object)Console.WriteLine("待导入批次 "+V("import"));
        }else if(method=="metrics"){
            var t=data.GetProperty("traffic");
            Console.WriteLine(t.ValueKind!=JsonValueKind.Object?"无当前采样":$"V2 活动隧道 {Get(t,"active")}，上传 {Get(t,"upload")} 字节，下载 {Get(t,"download")} 字节。");
            Console.WriteLine("最近测量 "+V("probe"));
        }else if(method=="explain"){
            var app=data.GetProperty("application");
            string path=Get(app,"action") switch{"native"=>"原生连接","dedicated"=>"AI 专用组","general"=>"通用组",_=>"停止"};
            Console.WriteLine($"自愿接入的 HTTPS 客户端会选择{path}，规则 {Get(app,"rule")}，依据 {Get(app,"reason")}。无失败回退。");
            Console.WriteLine($"显式规则 {V("rule")}，当前动作 {V("effective")}。没有此应用的直接观测记录。");
        }else if(method=="plan"){
            Console.WriteLine($"{V("action")}  {V("from")} → {V("to")}  目标 {V("target")}，最多 {V("budget")} 次。");
            if(data.TryGetProperty("comparison",out var budget)&&budget.ValueKind==JsonValueKind.Object)
                Console.WriteLine($"路径 {Get(budget,"path")}，正文上限 {Get(budget,"maxBodyBytes")} 字节，总时限 {Get(budget,"totalSeconds")} 秒，无进展 {Get(budget,"idleSeconds")} 秒即停止。");
            Console.WriteLine($"计划 {V("plan")}，请在桌面核对并批准。");
        }else Console.WriteLine(JsonSerializer.Serialize(data,new JsonSerializerOptions{WriteIndented=true}));
    }
    static async Task<string> Rescue(string action,bool lab){
        var q=new Request("status",Request.Id());
        if(action=="disconnect")return await LocalBus.Call(q with{Method="emergency"},lab);
        if(action is not ("inspect" or "restore"))return Request.Fail(q,"invalid");
        if(!Directory.Exists(LocalStore.Home(lab)))return Request.Fail(q,"empty");
        try{
            using var store=new LocalStore(lab);
            if(action=="restore"){
                if(!lab){
                    if(Console.IsInputRedirected||Console.IsOutputRedirected)return Request.Fail(q,"interactive_required");
                    Console.WriteLine("恢复会替换当前配置并忘记未保留的节点。按 R 确认，其他键取消。");
                    if(Console.ReadKey(true).Key!=ConsoleKey.R)return Request.Fail(q,"cancelled");
                }
                try{store.Recover();}catch{return Request.Fail(q,"no_valid_revision");}
            }
            return Request.Reply(q,action=="restore"?"restored_offline":"static",
                new{online=false,state=store.State,missing=store.Missing,available=store.Available(),
                    selected=store.Profile.General,dedicated=store.Profile.Dedicated,interrupted=store.Interrupted,
                    last=store.Book.Recent.FirstOrDefault()},version:store.Book.Head,evidence:"static");
        }catch(IOException){return Request.Fail(q,"writer_busy");}catch{return Request.Fail(q,"storage_unavailable");}
    }
    static async Task<string> Invoke(string name,string body,bool bridge,bool lab){
        var invalid=new Request("bad",Request.Id());
        try{
            var spec=Methods.Single(m=>(bridge?"dshproxy_"+m.Name:m.Method)==name);
            var obj=JsonNode.Parse(body,documentOptions:new(){AllowDuplicateProperties=false,MaxDepth=4})!.AsObject();
            if(obj.Any(x=>!Keys(spec.Keys+" requestId").Contains(x.Key)||x.Value==null)||Keys(spec.Required).Any(x=>!obj.ContainsKey(x)))throw new FormatException();
            obj.Add("method",spec.Method);
            if(!obj.ContainsKey("requestId"))obj.Add("requestId",Request.Id());
            var request=obj.Deserialize<Request>(Request.Format)!;
            if(request.Path!=null&&(spec.Method=="plan"&&request.Action!="download"||request.Path is not ("kernel" or "entry")))
                return Request.Fail(invalid,"invalid_path");
            if(!Request.IsId(request.RequestId)||body.Length>4096)throw new FormatException();
            return await LocalBus.Call(request,lab);
        }catch{return Request.Fail(invalid,"invalid");}
    }
}
