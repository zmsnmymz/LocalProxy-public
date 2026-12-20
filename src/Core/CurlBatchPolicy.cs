namespace DshProxy.Core;

// curl treats each noproxy element as a domain suffix, not an exact name.
// It is safe only within this closed URL set, with redirects and globbing off.
public static class CurlBatchPolicy
{
    public static bool TryPlan(IReadOnlyList<string> urls,Func<string,string> decide,out string bypass){
        bypass="";
        if(urls.Count is <1 or >16)return false;
        var native=new List<string>();
        var other=new List<string>();
        foreach(var url in urls){
            if(!AppPolicy.TryTarget(url,out var uri)||url.Contains('"'))return false;
            string host=uri!.IdnHost.ToLowerInvariant();
            switch(decide(host)){
                case "native":
                    if(!native.Contains(host))native.Add(host);
                    break;
                case "general" or "dedicated" or "reject": other.Add(host); break;
                default: return false;
            }
        }
        if(other.Any(host=>native.Any(n=>host==n||host.EndsWith("."+n,StringComparison.Ordinal))))return false;
        bypass=string.Join(',',native);
        return true;
    }
}
