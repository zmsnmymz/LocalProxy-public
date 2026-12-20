namespace DshProxy.Core;

// A PAC result is a decision, never a socket address to follow. Accept exactly
// one directive from this run, with no implicit alternative on an error.
public static class ClientPac
{
    public static string Match(string[] choices,uint error,int general,int dedicated,int deny){
        if(error!=0||choices is not [var one]||general is <20000 or >65535||
           dedicated is <20000 or >65535||deny is <20000 or >65535||
           general==dedicated||general==deny||dedicated==deny)return "refuse";
        if(one=="DIRECT")return "native";
        if(one==FormattableString.Invariant($"127.0.0.1:{general}"))return "general";
        if(one==FormattableString.Invariant($"127.0.0.1:{dedicated}"))return "dedicated";
        return "refuse";
    }

    // Keep the original rule order, exactness and subdomain exceptions. The
    // aliases are confined to the closed synthetic namespace used by AppOrigin.
    public static Policy Fixture(Policy policy)=>policy with{Rules=policy.Rules.Select(r=>r with{
        Domains=r.Domains.Select(d=>d+".invalid").Concat(r.Id=="AI"?["ai.invalid"]:Array.Empty<string>()).ToArray()
    }).ToArray()};

    // curl NO_PROXY matches a whole subtree. A successful PAC query for
    // one host does not justify bypassing a child exception or an exact rule.
    public static bool NativeZone(Policy aliases,string zone,Block[] blocks){
        if(!SessionFixture.Zones.Contains(zone)||!zone.EndsWith(".invalid",StringComparison.Ordinal))return false;
        static bool Below(string a,string b)=>a.Equals(b,StringComparison.OrdinalIgnoreCase)||
            a.EndsWith("."+b,StringComparison.OrdinalIgnoreCase);
        if(blocks.Any(b=>!ExplicitPolicy.Valid(b.Domain)||b.Kind is not ("exact" or "suffix")||
            Below(b.Domain,zone)||Below(zone,b.Domain)))return false;
        var r=aliases.Match(Host.Parse(zone));
        return !r.Exact&&r.Applies(zone)&&AppPolicy.Native(r)&&r.Core!=Route.Dedicated&&r.Desktop!=Pac.P&&
            !aliases.Rules.Any(x=>x.Domains.Any(d=>Below(d,zone))&&
                (x.Core==Route.Dedicated||x.Desktop==Pac.P||!AppPolicy.Native(x)))&&
            PacPlan.Decide(aliases,zone,blocks).Action=="native";
    }
}
