using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using System.Security.Cryptography;
using System.Text;

namespace DshProxy.Core;

public enum Entry { Desktop, Phone, Explicit }
public enum Mode { Compatible, Strict }
public enum Pac { D, F, P, Skip, Invalid }
public enum Route { Unknown, Dedicated, General, Direct, Download, Regional }
public enum Failure { None, Local, Upstream }
public enum Outcome { Bypass, Dedicated, General, Download, Direct, Unknown, Blocked }

public sealed record Rule(string Id, int Priority, string Service, bool Exact, string[] Domains,
    Pac Desktop, Pac Phone, Route Core)
{
    public bool Applies(string name) => Domains.Any(d => name == d ||
        (!Exact && name.EndsWith("." + d, StringComparison.Ordinal)));
    public bool Steam => Id is "STORE" or "LOGIN" or "COMMUNITY" or "DL-EDGE" or "DL-CN"
        or "DL" or "CDN" or "CM" or "PROBE" or "STEAM";
    public Pac Client(Entry entry, Mode mode)
    {
        if (entry == Entry.Explicit) return Pac.Skip;
        var action = entry == Entry.Phone ? Phone : Desktop;
        return mode == Mode.Strict && Steam && action == Pac.F ? Pac.P : action;
    }
}

public sealed record Policy(int Schema, string Revision, Rule[] Rules)
{
    public static readonly string[] Protected =
        ["chatgpt.com", "openai.com", "oaistatic.com", "oaiusercontent.com", "auth0.com", "sora.com"];
    static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web)
    {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        AllowDuplicateProperties = false, RespectNullableAnnotations = true,
        RespectRequiredConstructorParameters = true, PropertyNameCaseInsensitive = false,
        Converters = { new JsonStringEnumConverter(null, false) }
    };
    public static Policy Read(string raw)
    {
        if (raw.Length > 256000) throw new InvalidDataException("策略过大");
        var node = JsonNode.Parse(raw)?.AsObject() ?? throw new InvalidDataException("策略缺失");
        var schema=node["schema"]?.GetValue<int>();
        if(schema is not (1 or 2)) throw new InvalidDataException("不支持该策略版本");
        if (schema == 1)
        {
            // v1 had a single client selector. The migration is in-memory, never a write-back.
            foreach (var rule in node["rules"]!.AsArray())
            {
                if (rule!["phone"] != null || rule["desktop"] != null) throw new InvalidDataException("版本混用");
                var v = rule["pac"]!.GetValue<string>();
                rule.AsObject().Remove("pac");
                rule["desktop"] = v;
                rule["phone"] = v;
            }
            node["schema"] = 2;
        }
        var p = node.Deserialize<Policy>(Options) ?? throw new InvalidDataException();
        if (p.Schema != 2 || !Regex.IsMatch(p.Revision, @"\A[a-z0-9.-]{1,40}\z") ||
            p.Rules.Length is < 1 or > 300 || p.Rules.Any(r => r is null))
            throw new InvalidDataException("策略版本或规则数量无效");
        var ids = new HashSet<string>();
        var domains = new HashSet<string>();
        int last = 0;
        foreach (var rule in p.Rules)
        {
            if (!Regex.IsMatch(rule.Id, @"\A[A-Z][A-Z0-9-]{0,30}\z") || !ids.Add(rule.Id)
                || rule.Priority <= last || rule.Priority >= 9999 || rule.Service.Length is 0 or > 60
                || rule.Domains.Length is < 1 or > 128 || rule.Core == Route.Unknown
                || rule.Desktop is Pac.Invalid or Pac.Skip || rule.Phone is Pac.Invalid or Pac.Skip)
                throw new InvalidDataException("优先级、标识或动作冲突");
            foreach (string d in rule.Domains)
            {
                var h = Host.Parse(d);
                if (h.Kind != HostKind.Domain || h.Name != d || (!d.Contains('.') && d!="goog") ||
                    !domains.Add(rule.Exact + ":" + d) || p.Rules.TakeWhile(r => r != rule)
                        .Any(r => !r.Exact && r.Applies(d)))
                    throw new InvalidDataException($"规则冲突或域名无效 {rule.Id}");
            }
            last = rule.Priority;
        }
        var first = p.Rules[0];
        if (first is not { Id: "AI", Exact: false, Desktop: Pac.P, Phone: Pac.P, Core: Route.Dedicated }
            || !Protected.All(first.Domains.Contains)) throw new InvalidDataException("保护集不可降级");
        return p;
    }
    public string Version(Mode mode) => Revision + "-" + mode + "-" +
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(this, Options))))[..12];

    static readonly Rule Local = new("LOCAL", 1, "本地地址", true, [], Pac.D, Pac.D, Route.Direct);
    static readonly Rule Default = new("DEFAULT", 9999, "未分类 · 兼容兜底", true, [], Pac.F, Pac.F, Route.General);
    static readonly Rule Bad = new("INVALID", 0, "目标格式无效", true, [], Pac.Invalid, Pac.Invalid, Route.Unknown);
    public Rule Match(Host h) => h.Kind == HostKind.Invalid ? Bad : h.Local ? Local :
        Rules.FirstOrDefault(r => r.Applies(h.Name)) ?? Default;
}

public sealed record Decision(HostKind Input, Entry Entry, Mode Mode, string Id, int Priority, string Service,
    Pac Pac, Route Core, bool CanFallback, Outcome Result, string Version, string Confidence, string Evidence, string Reason)
{
    public string ClientChain => Pac switch { Pac.D => "DIRECT · 绕过本层", Pac.P => "本机代理 → 失败阻断",
        Pac.F => "代理 → DIRECT", Pac.Skip => "跳过 PAC", _ => "输入无效" };
    public string KernelChain => (Core switch { Route.Dedicated => "AI 专用组", Route.General => "通用组",
        Route.Download => "专用下载组", Route.Direct => "DIRECT", Route.Regional => "待地域规则判定", _ => "未知" })
        + (CanFallback ? " → DIRECT" : Core is Route.Dedicated or Route.General or Route.Download ? " → 失败阻断" : "");
    public string Display => Result switch { Outcome.Bypass => "绕过 PAC 代理", Outcome.Dedicated => "AI 专用组",
        Outcome.General => "通用代理组", Outcome.Direct => "DIRECT", Outcome.Download => "专用下载组",
        Outcome.Blocked => "阻断", _ => "未知" };
    public string Explain() => $"{Service}  [{Id} · {Priority}]  {Input}  {Entry} / {Mode}\n" +
        $"PAC  {ClientChain}\n内核（若进入）  {KernelChain}\n候选  {Display} · {Reason}\n" +
        $"{Evidence} · {Confidence} · {Version}\n实际出口  未观测";
}

public sealed class Router(Policy policy)
{
    readonly string[] versions = [policy.Version(Mode.Compatible), policy.Version(Mode.Strict)];
    public Decision Explain(string input, Entry entry = Entry.Desktop, Mode mode = Mode.Compatible,
                            Failure failure = Failure.None, bool trustedDownloader = false)
    {
        var h = Host.Parse(input);
        var rule = policy.Match(h);
        if (trustedDownloader && entry == Entry.Explicit && rule.Id == "DEFAULT" && h.Kind == HostKind.Domain)
        {
            bool github = h.Name == "github.com" || h.Name.EndsWith(".github.com",StringComparison.Ordinal);
            rule = new Rule(github ? "ARIA-GIT" : "ARIA-LAST", github ? 9000 : 9998, "已确认身份的下载客户端",
                true,[],Pac.Skip,Pac.Skip,github ? Route.Download : Route.Regional);
        }
        var pac = rule.Client(entry, mode);
        var fallback = rule.Core == Route.General && !(rule.Steam && mode == Mode.Strict);
        var (result, why) = (h.Kind, pac, failure, rule.Core) switch
        {
            (HostKind.Invalid, _, _, _) => (Outcome.Unknown, "拒绝解释非法主机或端口"),
            (_, Pac.D, _, _) => (Outcome.Bypass, "未进入内核，无法确认 UU 接管"),
            (_, Pac.F, Failure.Local, _) => (Outcome.Direct, "模拟本机故障，客户端允许回退"),
            (_, _, Failure.Local, _) => (Outcome.Blocked, "模拟代理不可达，客户端没有直连选项"),
            (_, _, _, Route.Direct) => (Outcome.Direct, "内核静态直连"),
            (_, _, _, Route.Regional) => (Outcome.Unknown, "离线未验证地域数据"),
            (_, _, Failure.Upstream, _) when fallback => (Outcome.Direct, "模拟上游失效，通用组允许回退"),
            (_, _, Failure.Upstream, _) => (Outcome.Blocked, "模拟无可用可信候选，禁止直连"),
            (_, _, _, Route.Dedicated) => (Outcome.Dedicated, "保护优先，专用组无直连成员"),
            (_, _, _, Route.Download) => (Outcome.Download, rule.Id=="ARIA-GIT"?"模拟受信下载器与 GitHub 域名，实际地域条目待验":"匹配下载例外"),
            _ => (Outcome.General, "仅计算规则，未探测上游")
        };
        return new(h.Kind, entry, mode, rule.Id, rule.Priority, rule.Service, pac, rule.Core, fallback,
            result, versions[(int)mode], rule.Id is "DEFAULT" or "INVALID" || result == Outcome.Unknown ? "不确定" : "规则明确",
            "脱敏策略" + (failure == Failure.None ? "" : " / 故障模拟"), why);
    }
}
