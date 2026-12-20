namespace DshProxy.Core;

// A CONNECT from the single browser's network service. The broker reconstructs
// the inner authenticated request and never forwards arbitrary proxy headers.
public static class EdgeConnect
{
    public static bool NetworkRole(string[] args)=>
        args.Count(a=>a.StartsWith("--type=",StringComparison.Ordinal))==1&&args.Contains("--type=utility")&&
        args.Count(a=>a.StartsWith("--utility-sub-type=",StringComparison.Ordinal))==1&&args.Contains("--utility-sub-type=network.mojom.NetworkService");

    public static bool TryParse(string[] rows,out string host,int port=443){
        host="";
        if(port!=443&&port is <20000 or >65535 ||rows.Length is <2 or >64 ||
            rows.Any(s=>string.IsNullOrEmpty(s)||s.Any(c=>c<32||c>126))||!ExplicitRequest.Valid(rows))return false;
        var req=rows[0].Split(' ');
        if(req[2]!="HTTP/1.1")return false;
        var h=Host.Parse(req[1]);
        if(!ExplicitPolicy.Valid(h.Name)||h.Port!=port||
            !req[1].Equals(h.Name+":"+port,StringComparison.OrdinalIgnoreCase))return false;
        foreach(var row in rows.Skip(1)){
            string key=row[..row.IndexOf(':')].ToLowerInvariant();
            if(key is "authorization" or "proxy-authorization" or "content-length" or "transfer-encoding" or
                "upgrade" or "trailer" or "expect" or "cookie")return false;
        }
        host=h.Name.ToLowerInvariant();return true;
    }
}

// Encrypted return bytes, including TLS alerts, are not an HTTP success signal.
public sealed class EdgeCounter
{
    readonly object sync=new();
    long started,reply,empty;
    public sealed record Reading(long Started,long WithReply,long WithoutReply,long Pending);
    public Reading Snapshot(){lock(sync)return new(started,reply,empty,started-reply-empty);}
    public Flight Begin(){lock(sync){started++;return new(this);}}
    public sealed class Flight(EdgeCounter owner):IDisposable
    {
        bool recorded;
        void End(bool received){
            lock(owner.sync){
                if(recorded)return;
                if(received)owner.reply++;else owner.empty++;
                recorded=true;
            }
        }
        public void Seen()=>End(true);
        public void Dispose()=>End(false);
    }
}
