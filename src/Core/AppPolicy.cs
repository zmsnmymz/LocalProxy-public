namespace DshProxy.Core;

// A new HTTPS connection made by the participating client. Never convert
// a refusal by the explicit proxy into permission to use a native socket.
public sealed class AppPolicy(Policy source,bool lab=false)
{
    public static bool TryTarget(string? raw,out Uri? uri){
        uri=null;
        if(raw==null||raw.Length is <10 or >2048||raw.Any(c=>c<=32||c>=127||c is '\\' or '#')||
           !raw.StartsWith("https://",StringComparison.OrdinalIgnoreCase)||
           !Uri.TryCreate(raw,UriKind.Absolute,out uri))return false;
        var authority=raw[8..].Split('/','?')[0];
        return uri.Port==443&&uri.UserInfo==""&&ExplicitPolicy.Valid(uri.IdnHost)&&
            (authority.Equals(uri.IdnHost,StringComparison.OrdinalIgnoreCase)||
             authority.Equals(uri.IdnHost+":443",StringComparison.OrdinalIgnoreCase));
    }
    public Verdict DecideStandard(string? domain,IEnumerable<Block> blocks,bool general,bool dedicated){
        var v=Decide(domain,blocks,general,dedicated);
        return v.Action=="native"?v with{Action="relay"}:v;
    }
    readonly ExplicitPolicy entry=new(source,lab);
    public string Revision {get;}="app1-"+source.Version(Mode.Strict);
    internal static bool Native(Rule r)=>r.Desktop==Pac.D||r.Core is Route.Direct or Route.Download||
        r.Id is "DL" or "DL-EDGE" or "DL-CN" or "DL-LOCAL" or "DL-SUB";
    public Verdict Decide(string? domain,IEnumerable<Block> blocks,bool general,bool dedicated){
        if(!ExplicitPolicy.Valid(domain))return new("reject","unsupported","invalid");
        string host=domain!.ToLowerInvariant();
        foreach(var b in blocks){
            if(b.Kind is not ("exact" or "suffix")||!ExplicitPolicy.Valid(b.Domain))
                return new("reject","invalid_block","policy");
            if(host.Equals(b.Domain,StringComparison.OrdinalIgnoreCase)||
                b.Kind=="suffix"&&host.EndsWith("."+b.Domain,StringComparison.OrdinalIgnoreCase))
                return new("reject","user_"+b.Kind,"policy");
        }
        if(entry.IsPrivate(host))return entry.Decide(host,[],dedicated);
        var r=source.Match(Host.Parse(entry.RuleHost(host)));
        if(r.Core==Route.Dedicated||r.Desktop==Pac.P)return new("reject","unconfirmed_protection","policy");
        if(Native(r))
            return new("native",r.Id,r.Steam?"steam":"classified");
        var allowed=entry.Decide(host,[],dedicated);
        if(allowed.Action!="general")return new("reject",allowed.Rule,allowed.Category);
        return general?allowed:new("reject","general_unavailable",allowed.Category);
    }
}

// Contains no target address, secret, or grant. A fresh desktop decision
// must match the captured session and revision at each connection.
public sealed record AppRoute(string Action,string Rule,string Category,string Reason,string Preferred,
    string PolicyVersion,int Serial,int? Entry,string? Node,bool Fallback=false,
    string Scope="opt_in_https_443",string Observed="unknown",string Acceleration="unknown");
