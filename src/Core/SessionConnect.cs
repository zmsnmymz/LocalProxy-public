namespace DshProxy.Core;

// The password-free channel carries only a TLS tunnel. Never forward
// plaintext HTTP, credentials, DNS literals or proxy-specific request data.
public static class SessionConnect
{
    public static bool TryParse(string[] rows,int port,out string host){
        host="";
        if(!EdgeConnect.TryParse(rows,out string name,port))return false;
        var keys=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach(var row in rows.Skip(1)){
            int colon=row.IndexOf(':');
            var key=row[..colon].ToLowerInvariant();
            if(!keys.Add(key))return false;
            if(key=="host")continue;
            if(key is not ("connection" or "proxy-connection")||
               !row[(colon+1)..].Trim().Equals("keep-alive",StringComparison.OrdinalIgnoreCase))return false;
        }
        host=name;
        return true;
    }
}
