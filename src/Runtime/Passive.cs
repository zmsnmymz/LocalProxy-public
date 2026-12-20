using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using DshProxy.Core;
using System.Runtime.CompilerServices;
[assembly: InternalsVisibleTo("Specs")]

namespace DshProxy.Runtime;

public enum Difference { Same, Repair, Pending, Unexplained, Insufficient }
public sealed record ObservedGroup(string Name,string Selected,string Type,int? Delay,DateTimeOffset? Checked);
public sealed record ObservedNode(string Name,bool Selected,int Connections);
public sealed record Flow(string App,string Basis,string Path,string SourceRule,string Expected,Difference Difference,int Count)
{
    public string Code {get;init;}="?";
    public string Reason {get;init;}="未知";
    public bool VerifiedGameBypass {get;init;}
    // Null belongs to old in-memory fixtures. Live projections always set this, including None.
    public GameId? Game {get;init;}
    public GameId GameSignal=>Game??GameHints.Service(Code);
    public string ApplicationConfidence=>Basis switch { "业务域名"=>"业务可识别，程序未知","程序名推测"=>"程序名推测",_=>"归属未知" };
    public string PolicyConfidence=>Code=="?"?"策略未知":"仅出口类别明确";
}
public sealed record ExtraCheck(int Position,string Type,string Purpose,bool Verified,string Handling);
public sealed record ComparisonCounts(int Same,int Repair,int Pending,int Unexplained,int Insufficient)
{
    public int Total=> Same+Repair+Pending+Unexplained+Insufficient;
    public static ComparisonCounts Count(IEnumerable<Flow> flows){
        int[] categories=new int[5];
        foreach(var f in flows) categories[(int)f.Difference]+=f.Count;
        return new(categories[0],categories[1],categories[2],categories[3],categories[4]);
    }
}
public sealed record LiveView(Flow[] Apps,ObservedGroup[] Groups,ObservedNode[] Nodes,ExtraCheck[] Additional,long Download,long Upload,int DomainMatches,int RuleCount,int GameSignals)
{
    public ComparisonCounts Counts=>ComparisonCounts.Count(Apps);
    public string Distribution(string name){
        var totals=Apps.Where(f=>f.Path.StartsWith(name+" → ",StringComparison.Ordinal))
            .GroupBy(f=>f.Path.Split(" → ")[^1]).Select(g=>(Label:g.Key,N:g.Sum(f=>f.Count))).OrderByDescending(g=>g.N).ToArray();
        return totals.Length==0?"未观测到":string.Join("、",totals.Take(5).Select(t=>$"{t.Label} × {t.N}"))+
            (totals.Length>5?$"，其余 {totals.Skip(5).Sum(t=>t.N)} 条":"");
    }
}
internal static class SafeJson
{
    public static JsonElement Field(this JsonElement e,string k)=>e.ValueKind==JsonValueKind.Object && e.TryGetProperty(k,out var v)?v:default;
    public static string Val(this JsonElement e,string k,int limit=256){
        var v=e.Field(k);
        return v.ValueKind==JsonValueKind.String && v.GetString() is {} s && s.Length<=limit ? s : "";
    }
    public static long Counter(this JsonElement e,string k)=>e.Field(k) is {ValueKind:JsonValueKind.Number} v && v.TryGetInt64(out long n) && n>=0 ? n : throw new InvalidDataException();
    public static JsonElement.ArrayEnumerator Items(this JsonElement e,int max)
    {
        if(e.ValueKind!=JsonValueKind.Array||e.GetArrayLength()>max)throw new InvalidDataException();
        return e.EnumerateArray();
    }
}

// All identifiers stay inside a single observation session. Never retain input labels or destinations.
internal sealed class AliasBook
{
    readonly byte[] salt=RandomNumberGenerator.GetBytes(32);
    readonly Dictionary<string,string> aliases=[];
    int nodes,groups;
    public string Key(string value) => value.Length is 0 or >256 ? "" :
        Convert.ToHexString(HMACSHA256.HashData(salt,Encoding.UTF8.GetBytes(value)));
    public string Label(string key,bool group=false){
        if(key=="")return "未知";
        if(!aliases.TryGetValue(key,out var name)){
            if(aliases.Count>=2048)throw new InvalidDataException();
            aliases[key]=name=group?$"策略组 {++groups:00}":$"节点 {++nodes:00}";
        }
        return name;
    }
}
internal sealed class Catalog(AliasBook book)
{
    const string Direct="本地直连";
    readonly Dictionary<string,string> role=[];
    readonly Dictionary<string,string> labels=[];
    readonly HashSet<string> groupKeys=[];
    readonly HashSet<string> selected=[];
    readonly Dictionary<string,string> leaves=[];
    readonly Dictionary<string,HashSet<string>> membership=[];
    readonly List<ObservedGroup> groups=[];
    ExtraCheck[] checks=[];
    int domainMatches,ruleCount;
    static readonly Lazy<string[]> DomainContract=new(()=>Samples.Text("explicit.csv").Split('\n',StringSplitOptions.RemoveEmptyEntries)
        .Skip(1).Select(x=>x.TrimEnd().Split(',')).Select(f=>string.Join("|",f[0]=="DOMAIN"?"Domain":"DomainSuffix",f[1],f[2])).ToArray());
    string oldDuel="";
    readonly string direct=book.Key("DIRECT");
    readonly string global=book.Key("GLOBAL");
    internal static Catalog Read(AliasBook book, JsonElement rules)
    {
        var result=new Catalog(book);
        var items=rules.Field("rules").Items(4096).ToArray();
        foreach(var r in items)
        {
            if(r.Val("type") is not ("Domain" or "DomainSuffix")) continue;
            if(r.Val("payload")=="d2z2594camlaoa.cloudfront.net" && r.Val("type")=="Domain")result.oldDuel=book.Key(r.Val("proxy"));
            var role=r.Val("payload") switch{
                "openai.com"=>"专用组","steamcommunity.com"=>"通用组",
                "downloadcommon.limbuscompanycdn.org"=>"下载组",_=>null};
            var target=book.Key(r.Val("proxy"));
            if(role!=null && target!="" && target!=result.direct)
                result.role[target]=result.role.TryGetValue(target,out var prior) && prior!=role?"未确认组":role;
        }
        result.ruleCount=items.Length;
        var seen=new HashSet<string>(StringComparer.Ordinal);
        foreach(var item in items){
            var kind=item.Val("type");
            if(kind is not ("Domain" or "DomainSuffix"))continue;
            var name=item.Val("payload");var k=book.Key(item.Val("proxy"));
            var old=result.Role(k) switch{"专用组"=>"Dedicated","通用组"=>"General","本地直连"=>"Direct","下载组"=>"Download",
                "未知" when name=="d2z2594camlaoa.cloudfront.net" && k!="" && k==result.oldDuel=>"GameGroup",_=>"Unknown"};
            seen.Add(string.Join("|",kind,name,old));
        }
        result.domainMatches=DomainContract.Value.Count(seen.Contains);
        result.checks=RuleInventory.Check(items,k=>result.Role(book.Key(k)));

        return result;
    }
    string Role(string k)=>k==direct?Direct:role.GetValueOrDefault(k,"未知");
    string Display(string k)=>labels.GetValueOrDefault(k,"未知");
    internal void SetGroups(JsonElement groupData)=>ReadGroups(groupData.Field("proxies").Items(256).ToArray());
    void ReadGroups(JsonElement[] items)
    {
        foreach(var item in items){
            var k=book.Key(item.Val("name"));
            if(k==""||!groupKeys.Add(k))throw new InvalidDataException();
            labels[k]=k==global?"全局选择":role.GetValueOrDefault(k)??book.Label(k,true);
        }
        labels[direct]=Direct;
        foreach(var name in new[]{"REJECT","REJECT-DROP","PASS","COMPATIBLE"})labels[book.Key(name)]="内置策略";
        Dictionary<string,string> next=[];
        foreach(var item in items.OrderByDescending(x=>x.Val("name")=="GLOBAL")){
            var key=book.Key(item.Val("name"));
            var members=new HashSet<string>();
            foreach(var value in item.Field("all").Items(2048))
            {
                if(value.ValueKind!=JsonValueKind.String)throw new InvalidDataException();
                var k=book.Key(value.GetString()!);
                if(k=="")continue;
                members.Add(k);
                if(!labels.ContainsKey(k))labels[k]=leaves[k]=book.Label(k);
            }
            membership[key]=members;
            var now=book.Key(item.Val("now"));
            if(members.Contains(now))next[key]=now;
        }
        foreach(var item in items){
            var key=book.Key(item.Val("name"));
            var type=item.Val("type") switch{"Selector"=>"手动选择","URLTest"=>"自动选择","Fallback"=>"故障切换","LoadBalance"=>"负载均衡",_=>"其他"};
            string path=type=="负载均衡"?"按连接分配":"未知";
            HashSet<string> visited=[key];
            List<string> names=[];
            var cursor=key;
            while(next.TryGetValue(cursor,out var sel)&&visited.Add(sel)&&visited.Count<=10){
                names.Add(Display(sel));cursor=sel;
                if(leaves.ContainsKey(sel))selected.Add(sel);
            }
            if(names.Count>0)path=string.Join(" → ",names);
            int? delay=null;DateTimeOffset? when=null;
            if(item.Field("history") is {ValueKind:JsonValueKind.Array} hist && hist.GetArrayLength()>0){
                var last=hist[hist.GetArrayLength()-1];
                if(last.Field("delay") is {ValueKind:JsonValueKind.Number} v && v.TryGetInt32(out var n) && n is >0 and <60000
                    && last.Field("time") is {ValueKind:JsonValueKind.String} t && t.TryGetDateTimeOffset(out var time) && time<=DateTimeOffset.Now){
                    delay=n;when=time.ToLocalTime();
                }
            }
            groups.Add(new(Display(key),path,type,delay,when));
        }
    }
    // Chains may omit intermediate selectors. Prove that the observed leaf belongs to the named
    // group via a bounded graph walk. Do not invent the omitted selector in the displayed path.
    readonly Dictionary<(string,string),bool> reachable=[];
    bool Belongs(string root,string target)
    {
        if(!membership.TryGetValue(root,out var directMembers))return false;
        if(directMembers.Contains(target))return true;
        if(reachable.TryGetValue((root,target),out bool found))return found;
        if(reachable.Count>=2048)return false;
        var seen=new HashSet<string>{root};
        var queue=new Queue<string>();
        queue.Enqueue(root);
        while(queue.TryDequeue(out var node)){
            var members=membership[node];
            if(members.Contains(target))return reachable[(root,target)]=true;
            foreach(var group in members)
                if(membership.ContainsKey(group)&&seen.Add(group))queue.Enqueue(group);
        }
        return reachable[(root,target)]=false;
    }
    internal LiveView Project(Policy policy,JsonElement data,CancellationToken token)
    {
        var counts=new Dictionary<string,int>();
        var flows=new Dictionary<Flow,int>();
        int gameSignals=0;
        foreach(var c in data.Field("connections").Items(16384)){
            token.ThrowIfCancellationRequested();
            var meta=c.Field("metadata");
            var host=Host.Parse(meta.Val("host"));
            var candidate=Independent.Decide(policy,new(host));
            var rule=policy.Match(host);
            var process=meta.Val("process",80);
            var (app,basis)=Passive.App(process,rule.Id,host.Name);
            var rawChain=c.Field("chains");
            var chain=rawChain.ValueKind==JsonValueKind.Array?rawChain.Items(32).Select(v=>v.ValueKind==JsonValueKind.String?book.Key(v.GetString()!):"").ToArray():[];
            var actual=chain.Length>0?Role(chain[^1]):"未知";
            var path=chain.Length>0?string.Join(" → ",chain.Reverse().Select(Display)):"未知";
            if(chain.Length>0 && leaves.ContainsKey(chain[0]))
                counts[chain[0]]=counts.GetValueOrDefault(chain[0])+1;
            var rawRule=c.Val("rule");
            var source=Passive.Rule(rawRule);
            var gameRule=rawRule=="AND" && checks[0].Verified &&
                RuleInventory.IsGameRule(c.Val("rulePayload",512));
            if(gameRule && actual==Direct){source="游戏会话规则";gameSignals++;}
            var verifiedGameBypass=gameRule && chain.Length==1 && chain[0]==direct;
            var expected=Passive.RouteName(candidate.Exit);
            var diff=Passive.Compare(candidate,rule.Steam,actual,chain.FirstOrDefault()==direct,source,
                chain.Length>0 && leaves.ContainsKey(chain[0]),chain.Length==1 && chain[0]==oldDuel);
            bool linkMissing=chain.Length!=chain.Distinct().Count();
            for(int i=1;i<chain.Length;i++)
                linkMissing|=!Belongs(chain[i],chain[i-1]);
            if(linkMissing && diff is Difference.Same or Difference.Pending)diff=Difference.Insufficient;
            var row=new Flow(app,basis,path,source,expected,diff,0) {
                Code=candidate.Code,Reason=candidate.Certain && diff==Difference.Insufficient?
                    candidate.Evidence+(linkMissing?"，两次采样的线路关系无法核对":"，原链路或命中依据不完整"):candidate.Evidence,
                Game=GameHints.Classify(process,candidate.Code),
                VerifiedGameBypass=verifiedGameBypass
            };
            flows[row]=flows.GetValueOrDefault(row)+1;
        }
        return new(flows.Select(pair=>pair.Key with{Count=pair.Value}).OrderByDescending(f=>f.Count).ThenBy(f=>f.App).ToArray(),
            groups.OrderBy(g=>g.Name).ToArray(),leaves.Select(k=>new ObservedNode(k.Value,selected.Contains(k.Key),counts.GetValueOrDefault(k.Key))).OrderBy(n=>n.Name).ToArray(),
            checks,data.Counter("downloadTotal"),data.Counter("uploadTotal"),domainMatches,ruleCount,gameSignals);
    }
}
public static class Passive
{
    public static string Friendly(string name)=>name.Replace("专用组","AI 专用线路").Replace("通用组","通用线路")
        .Replace("下载组","下载线路").Replace("策略组 ","线路组 ");
    public static string Category(Difference d)=>d switch{
        Difference.Same=>"一致",Difference.Repair=>"预期修复",Difference.Pending=>"待决定",
        Difference.Unexplained=>"未解释",_=>"证据不足"};
    internal static string Rule(string s)=>s switch{
        "Domain"=>"精确域名","DomainSuffix"=>"域名后缀","DomainKeyword"=>"关键词",
        "ProcessName"=>"进程名","ProcessPath"=>"程序路径","GeoSite"=>"站点库","GeoIP"=>"地址库",
        "IPCIDR"=>"地址段","RuleSet"=>"规则集合","AND"=>"组合条件","Match"=>"最后一条",_=>"未知依据"};
    internal static string RouteName(Route exit) => exit switch{
        Route.Dedicated=>"专用组",Route.General=>"通用组",Route.Direct=>"本地直连",Route.Download=>"下载组",_=>"未知"};
    internal static Difference Compare(Candidate candidate,bool steam,string actual,bool directLeaf,string source,bool knownLeaf,bool duelOriginal=false)
    {
        var expected=RouteName(candidate.Exit);
        if(expected=="未知" || source=="未知依据")return Difference.Insufficient;
        if(candidate.Code=="MD-ASSET" && duelOriginal && knownLeaf && source=="精确域名" && actual=="未知")return Difference.Repair;
        if(actual=="未知" || (!directLeaf&&!knownLeaf) || (actual=="本地直连" && !directLeaf))return Difference.Insufficient;
        if(directLeaf && actual!="本地直连")
            return steam && actual=="通用组"?Difference.Pending:Difference.Unexplained;
        return expected==actual?Difference.Same:Difference.Unexplained;
    }
    internal static (string,string) App(string process,string id,string? host)
    {
        // A shared service hostname by itself is not proof of which application initiated a connection.
        var probable=process.ToLowerInvariant() switch {
            "codex.exe" or "codex-app.exe"=>"Codex","chatgpt.exe"=>"ChatGPT",
            _=>GameHints.Label(GameHints.Program(process))};
        if(probable!="")return (probable,"程序名推测");
        string app=id switch{
            "AI" when host=="chatgpt.com" || host?.EndsWith(".chatgpt.com",StringComparison.Ordinal)==true=>"ChatGPT",
            "AI"=>"OpenAI 等共享服务","STORE"=>"Steam 商店","COMMUNITY"=>"Steam 社区",
            "DL" or "DL-CN" or "DL-EDGE"=>"Steam 下载",
            "CM" or "LOGIN" or "STEAM" or "CDN" or "PROBE"=>"Steam 其他服务",
            "BILI" or "BILI-ASSET" or "BILI-API"=>"哔哩哔哩","WT" or "WT-AUTH"=>"战争雷霆",
            "MD" or "MD-ASSET"=>"游戏王 大师决斗","LIMBUS" or "LIMBUS-DL"=>"边狱巴士",
            "GAMES"=>"其他游戏平台",_=>""};
        return app==""?("其他连接","未归类"):(app,"业务域名");
    }
}
