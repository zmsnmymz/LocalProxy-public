using DshProxy.Core;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Jint;

namespace DshProxy.Runtime;

public static class Samples
{
    public static string Dir => Path.Combine(AppContext.BaseDirectory,"fixtures");
    public static string Text(string name) => File.ReadAllText(Path.Combine(Dir, name));
    public static Policy Load() => Policy.Read(Text("policy.json"));
    public static string Resolve(string name) => name.ToLowerInvariant() switch
    {
        "codex" => "api.openai.com", "chatgpt" => "chatgpt.com",
        "market" or "市场" => "steamcommunity.com", "steam" or "商店" => "store.steampowered.com",
        "wt" or "战雷" => "warthunder.com", "md" or "大师决斗" => "yugioh-masterduel.konami.net",
        "b站" => "www.bilibili.com", _ => name
    };
    public static Timeline Example()
    {
        var t = new Timeline();
        t.Record(Stage.Login,Health.Ready,0);
        t.Record(Stage.Network,Health.Ready,320);
        t.Record(Stage.Core,Health.Ready,1240);
        t.Record(Stage.Pac,Health.Ready,1430);
        t.Record(Stage.Explicit,Health.Ready,1260);
        t.Record(Stage.Pool,Health.Failed,2100,Reason.Timeout);
        t.Record(Stage.Pool,Health.Ready,3500);
        t.Record(Stage.Uu,Health.Failed,1620,Reason.Missing);
        return t;
    }
}
public sealed class Replay : IClock, IObservations
{
    public long Seconds { get; private set; }
    public IEnumerable<Observation> Read() => JsonSerializer.Deserialize<Observation[]>(Samples.Text("sessions.json"),
        new JsonSerializerOptions(JsonSerializerDefaults.Web) { Converters={new JsonStringEnumConverter()} })!;
    public string Run()
    {
        var b = new StringBuilder("合成 UU 观察  |  候选仅在内存保留 5 秒，生产动态写入关闭\n");
        var old = new HashSet<Host>();
        foreach (var frame in Read())
        {
            Seconds = frame.At;
            var x = Sessions.Project(frame,Seconds);
            string Endpoints(IEnumerable<Host> items) => string.Join(" ",items.Select(e => e.Name + ":" + e.Port));
            b.AppendLine($"{Seconds,2}s  {x.Label}  {x.Identity}  +[{Endpoints(x.Relays.Except(old))}]  −[{Endpoints(old.Except(x.Relays))}]");
            old = x.Relays.ToHashSet();
        }
        return b.Append("保护域和 Steam 商店保持静态规则。DIRECT 无法证明 UU 已接管。").ToString();
    }
}

public sealed class JsPac
{
    readonly Engine engine;
    readonly Entry client;
    public JsPac(string source, Entry client)
    {
        if (source.Length is 0 or > 256000) throw new InvalidDataException("PAC 大小异常");
        this.client = client;
        engine = new Engine(o => o.LimitMemory(16_000_000).LimitRecursion(48)
            .MaxStatements(50000).TimeoutInterval(TimeSpan.FromMilliseconds(800)));
        engine.Execute("function dnsDomainIs(h,d){return h.length>=d.length && h.slice(-d.length)===d;}");
        engine.Execute(source);
    }
    public Pac Evaluate(string host)
    {
        var result = engine.Invoke("FindProxyForURL","https://probe.invalid/",host).AsString();
        var proxy = "PROXY " + Compiler.Endpoint(client);
        return result == proxy ? Pac.P : result == proxy + "; DIRECT" ? Pac.F :
            result == "DIRECT" ? Pac.D : result == "PROXY 192.0.2.1:1" ? Pac.Invalid :
            throw new InvalidDataException("PAC 返回未知地址或动作");
    }
    public static void Verify(Policy p, Entry entry, Mode mode, string body)
    {
        var vm = new JsPac(body,entry);
        var router = new Router(p);
        var cases = p.Rules.SelectMany(r => r.Domains).Concat(
            ["a.chatgpt.com.", "10.steampowered.com", "127.example.com", "localhost", "[2001:db8::2]",
            "127.0.0.1", "10.0.0.2", "[fe80::1]", "203.0.113.1", "bad:65536", "openai.com.example.invalid"]);
        foreach (var name in cases)
            if (vm.Evaluate(name) != router.Explain(name,entry,mode).Pac) throw new InvalidDataException("PAC 行为与策略不符");
        if (body != Compiler.Script(p,entry,mode)) throw new InvalidDataException("PAC 生成摘要不符");
    }
}

public sealed record Bundle(string Version, Mode Mode, string Desktop, string Phone, string Kernel)
{
    public static Bundle Build(Policy p, Mode mode) => new(p.Version(mode),mode,Compiler.Script(p,Entry.Desktop,mode),
        Compiler.Script(p,Entry.Phone,mode),Compiler.Kernel(p,mode));
    public void Verify(Policy p)
    {
        if (Version != p.Version(Mode) || Kernel != Compiler.Kernel(p,Mode)) throw new InvalidDataException("版本或内核规则不符");
        JsPac.Verify(p,Entry.Desktop,Mode,Desktop);
        JsPac.Verify(p,Entry.Phone,Mode,Phone);
    }
    public Dictionary<string,string> Files() => new()
    {
        ["desktop.pac"]=Desktop, ["phone.pac"]=Phone, ["lab.yaml"]=Kernel
    };
}

public sealed record Cell(string Host, string Form, string Old, string Goal, string Actual,
                          string Category, string Rule, string Explicit, string Strict, string Why);
public static class Comparison
{
    public static string Explicit(Policy p)
    {
        var router=new Router(p);
        var rows=Samples.Text("explicit.csv").Split('\n',StringSplitOptions.RemoveEmptyEntries).Skip(1).ToArray();
        if(rows.Length!=167) throw new InvalidDataException("显式样本不完整");
        var b=new StringBuilder("原匹配,公开业务标识,原分组,目标分组,V2规则,分组结果,分类,子域抽查\n");
        foreach(var line in rows)
        {
            var fields=line.TrimEnd().Split(',');
            if(fields.Length!=4 || Host.Parse(fields[1]).Kind==HostKind.Invalid) throw new InvalidDataException("样本异常");
            var x=router.Explain(fields[1],Entry.Explicit);
            var child=fields[0]=="DOMAIN-SUFFIX" ? router.Explain("sample."+fields[1],Entry.Explicit).Core.ToString() : "-";
            var status=x.Core.ToString()!=fields[3] || (child!="-" && child!=fields[3]) ? "未解释偏差" :
                fields[2]!=fields[3] ? "预期修复" : "一致";
            b.AppendLine($"{line.TrimEnd()},{x.Id},{x.Core},{status},{child}");
        }
        return b.ToString();
    }
    public static List<Cell> Check(Policy p)
    {
        string[] forms = ["桌面停用","新版激活","桥接有效","桥接过期","桥接手机"];
        var rows = File.ReadAllLines(Path.Combine(Samples.Dir,"audit.csv")).Skip(1).Select(x=>x.Split(',')).ToArray();
        if (rows.Length!=23 || rows.Any(r=>r.Length!=9) || rows.Select(x=>x[0]).Distinct().Count()!=23)
            throw new InvalidDataException("历史样本损坏");
        var router = new Router(p);
        var list = new List<Cell>();
        for (int i=0; i<5; i++)
        {
            var entry = i==4 ? Entry.Phone : Entry.Desktop;
            var compat = new JsPac(Compiler.Script(p,entry,Mode.Compatible),entry);
            var strict = new JsPac(Compiler.Script(p,entry,Mode.Strict),entry);
            foreach (var a in rows)
            {
                var h = a[0];
                var d = router.Explain(h,entry);
                var exp = router.Explain(h,Entry.Explicit);
                string old=a[i+1], goal=a[i==4?7:6], actual=compat.Evaluate(h).ToString();
                string other = strict.Evaluate(h).ToString();
                bool ok = actual == goal && actual == d.Pac.ToString() && other == router.Explain(h,entry,Mode.Strict).Pac.ToString();
                var (tag,why) = !ok ? ("未解释偏差","JS 或策略偏离目标") : old==goal ? ("一致","静态策略") :
                    a[8] switch {
                        "numeric" => ("预期修复","严格解析地址，公网 IPv6 不按简单名处理"),
                        "lease" => ("预期修复","未证明独立过期，不发布裸 IP 或全平台动态豁免"),
                        _ => ("未解释偏差","需定位")
                    };
                list.Add(new(h,forms[i],old,goal,actual,tag,d.Id,exp.KernelChain,other,why));
            }
        }
        return list;
    }
    public static string Csv(List<Cell> cells)
    {
        var b = new StringBuilder("测试目标,历史形态,历史实录,V2目标,V2兼容JS,分类,规则,显式内核候选,V2严格JS,原因\n");
        foreach(var x in cells) b.AppendLine(string.Join(",", x.Host,x.Form,x.Old,x.Goal,x.Actual,x.Category,x.Rule,x.Explicit,x.Strict,x.Why));
        return b.ToString();
    }
    public static string Summary(List<Cell> cells)
    {
        var b = new StringBuilder("# 历史样本与 V2 策略对照\n\n");
        b.AppendLine($"原实验 23 × 5 个输入形态。V1 列为已归档的 T11 结果，V2 对每个形态执行两种模式的真实 JavaScript。共 {cells.Count} 格。");
        foreach(var g in cells.GroupBy(c=>c.Category)) b.AppendLine($"\n- {g.Key} {g.Count()} 格");
        b.AppendLine($"\n- 未解释偏差合计 {cells.Count(c=>c.Category=="未解释偏差")} 格");
        b.AppendLine($"\n严格模式另有 {cells.Count(c=>c.Strict!=c.Actual)} 格变化（与兼容模式比较，待决定，不计入上面的差异）。\n");
        b.AppendLine("D 表示绕开代理，F 表示代理可回退，P 表示仅代理。五列依次为桌面停用、新版激活、桥接有效、桥接过期、桥接手机。V2 默认关闭动态发布，前四列共用桌面静态正文。显式代理跳过 PAC。\n");
        b.AppendLine("| 目标 | 旧 PAC | V2 目标 | 兼容 JS | 严格 JS | 显式内核候选 |\n|---|---|---|---|---|---|");
        foreach(var g in cells.GroupBy(c=>c.Host))
            b.AppendLine($"| {g.Key} | {string.Concat(g.Select(c=>c.Old))} | {string.Concat(g.Select(c=>c.Goal))} | {string.Concat(g.Select(c=>c.Actual))} | {string.Concat(g.Select(c=>c.Strict))} | {g.First().Explicit} |");
        b.AppendLine("\n## 差异与决策\n");
        foreach (var g in cells.Where(c=>c.Category!="一致").GroupBy(c=>c.Why))
            b.AppendLine($"- {g.Key}。涉及 {string.Join("、",g.Select(c=>c.Host).Distinct())}。");
        b.AppendLine("- Steam 商店、社区及市场在兼容模式允许客户端和通用组分别回退。严格模式移除这两处回退。连接管理原有 PAC 直连保持不变。内核严格候选须另组。");
        b.AppendLine("- 显式代理另表以 167 个原始域名载荷及后缀子域作离线比较，动作仅使用匿名组类别。大师决斗资源原专用组改为直连。B 站网页地域判断待核实。这里不推断原组最终出口。");
        b.AppendLine("- 战雷旧进程豁免、模糊关键字、地域数据库和 DNS 解析无法仅由域名样本证明。这里没有观测出口或 UU 接管。");
        return b.ToString();
    }
}
