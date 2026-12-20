namespace DshProxy.Core;

// This checks explicit HTTP tunnel intent only. Authentication, target policy,
// group readiness and the positive handshake are independently enforced by EntryGate.
public static class ExplicitRequest
{
    public static bool Valid(string[] rows){
        if(rows.Length==0)return false;
        var request=rows[0].Split(' ');
        if(request.Length!=3||request[0]!="CONNECT"||request[1].Length==0||
           request[2] is not ("HTTP/1.0" or "HTTP/1.1"))return false;
        string authority=request[1];
        var host=Host.Parse(authority);
        // A loopback authority is needed by the isolated legacy fixture only.
        // The gate authorizes the exact destination separately, before this shape check.
        if(host.Kind==HostKind.Invalid||host.Port==null)return false;
        bool supplied=false,length=false;
        for(int i=1;i<rows.Length;i++){
            var row=rows[i];
            int colon=row.IndexOf(':');
            if(colon<=0||row[..colon].Any(c=>!char.IsAsciiLetterOrDigit(c)&&!"!#$%&'*+-.^_`|~".Contains(c))||
               row.Any(c=>char.IsControl(c)&&c!='\t'))return false;
            string key=row[..colon],value=row[(colon+1)..].Trim(' ','\t');
            if(key.Equals("Host",StringComparison.OrdinalIgnoreCase)){
                if(supplied||!(authority.Equals(value,StringComparison.OrdinalIgnoreCase)||
                   host.Port==443&&value.Equals(host.Name,StringComparison.OrdinalIgnoreCase)))return false;
                supplied=true;
            }
            if(key.Equals("Content-Length",StringComparison.OrdinalIgnoreCase)){
                if(length||value!="0")return false;
                length=true;
            }
            if(key.Equals("Transfer-Encoding",StringComparison.OrdinalIgnoreCase))return false;
        }
        return supplied||request[2]=="HTTP/1.0";
    }
}
