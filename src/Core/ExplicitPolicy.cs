namespace DshProxy.Core;

public sealed record Block(string Domain,string Kind);
public sealed record Verdict(string Action,string Rule,string Category);
public sealed class ExplicitPolicy
{
    public const string Download="download.invalid";
    public const string Ordinary="ordinary.invalid", Private="service.ai.invalid", Similar="service.ai.invalid.other.invalid";
    public static readonly string[] FixtureHosts=[Ordinary,Private,Similar,"store.steampowered.com.invalid","cdn.steamcontent.com.invalid","sub.ordinary.invalid","probe.invalid",Download];
    readonly Policy source;
    public AppPolicy Application()=>new(source,Test);
    readonly string[] protectedNames;
    readonly Rule[] rules;
    public bool Test {get;}
    public ExplicitPolicy(Policy policy,bool lab){
        source=policy;Test=lab;
        protectedNames=lab?[..Policy.Protected,"ai.invalid"]:Policy.Protected;
        rules=policy.Rules.OrderBy(r=>r.Priority).ToArray();
    }
    static bool Below(string name,string suffix)=>name==suffix||name.EndsWith("."+suffix,StringComparison.Ordinal);
    public static bool Valid(string? domain){
        var h=Host.Parse(domain);
        return h.Kind==HostKind.Domain && h.Name.Contains('.') && h.Port==null &&
            h.Name.Equals(domain,StringComparison.OrdinalIgnoreCase) && !Below(h.Name,"localhost")
            && !Below(h.Name,"local") && !Below(h.Name,"home.arpa") && !Below(h.Name,"internal");
    }
    public bool IsPrivate(string name)=>protectedNames.Any(p=>Below(name.ToLowerInvariant(),p));
    public bool Accept(Block b)=>b.Kind is "exact" or "suffix" && Valid(b.Domain) && !IsPrivate(b.Domain)
        && !protectedNames.Any(p=>Below(p,b.Domain.ToLowerInvariant()));
    static bool Limited(Rule r)=>r.Core!=Route.General || r.Id is "DL" or "DL-EDGE" or "DL-CN" or "DL-LOCAL" or "DL-SUB";
    // Only designated synthetic aliases in the isolated exercise lose their suffix.
    internal string RuleHost(string n)=>Test&&(SessionFixture.Kind(n) is "store" or "cn" or "download" or "community"||
        n is "store.steampowered.com.invalid" or
        "cdn.steamcontent.com.invalid" or "www.bilibili.com.invalid" or "auth.gaijinent.com.invalid" or
        "nested.xz.pphimalayanrt.com.invalid")?n[..^8]:n;
    public Verdict Decide(string? name,IEnumerable<Block> blocks,bool dedicated){
        if(!Valid(name))return new("reject","unsupported","invalid");
        var n=name!.ToLowerInvariant();
        if(IsPrivate(n))return new(dedicated?"dedicated":"reject",dedicated?"AI":"dedicated_unavailable","ai");
        foreach(var b in blocks) if(n==b.Domain||(b.Kind=="suffix"&&Below(n,b.Domain)))return new("reject","user_"+b.Kind,"ordinary");
        n=RuleHost(n);
        var r=rules.FirstOrDefault(x=>x.Applies(n));
        if(r==null)return new("general","default","ordinary");
        return new(Limited(r)?"reject":"general",r.Id,r.Steam?"steam":"classified");
    }
    public static string Group(string action)=>action switch{"general"=>"Choice","dedicated"=>"Dedicated",_=>"REJECT"};
    // Additional user denies are an atomic pre-filter at the entry. Removing one never adds a new core route.
    public string[] Compile(bool dedicated,IReadOnlyDictionary<string,int>? ports,IReadOnlyList<int> probes){
        var rows=new List<string>();
        if(Test!=(ports!=null))throw new InvalidOperationException();
        if(ports!=null){
            foreach(var (name,port) in ports){
                if(!FixtureHosts.Contains(name)||port is <20000 or >65535)throw new InvalidOperationException();
                string constraint=$"(NETWORK,TCP),(IP-CIDR,127.0.0.1/32,no-resolve),(DST-PORT,{port})";
                if(name is "probe.invalid" or Download){
                    foreach(var n in probes)rows.Add($"AND,({constraint},(IN-USER,probe{n})),Line{n}");
                    if(name=="probe.invalid")continue;
                }
                rows.Add($"AND,({constraint}),{Group(Decide(name,[],dedicated).Action)}");
            }
        }else{
            rows.Add("NETWORK,UDP,REJECT");
            rows.Add("NOT,((DST-PORT,443)),REJECT");
            foreach(var d in protectedNames)rows.Add("DOMAIN-SUFFIX,"+d+","+(dedicated?"Dedicated":"REJECT"));
            foreach(var n in probes)rows.Add($"AND,((DOMAIN,example.com),(IN-USER,probe{n})),Line{n}");
            foreach(var rule in rules){
                foreach(string d in rule.Domains)
                    rows.Add((rule.Exact?"DOMAIN,":"DOMAIN-SUFFIX,")+d+","+(rule.Id=="AI"?(dedicated?"Dedicated":"REJECT"):Limited(rule)?"REJECT":"Choice"));
            }
            rows.Add("NETWORK,TCP,Choice");
        }
        rows.Add("MATCH,REJECT");
        return rows.ToArray();
    }
}
