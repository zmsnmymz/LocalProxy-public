using System.Security.Cryptography;
using System.Text;
using DshProxy.Core;

namespace DshProxy.Runtime;

// Separate from the management protocol. Even holders of an application
// password may request only the current route. No URL, headers or content.
public static class SessionQuery
{
    static byte[] Mac(string key,string id,int pid,string domain){
        var raw=Encoding.ASCII.GetBytes(key);
        try{return HMACSHA256.HashData(raw,Encoding.ASCII.GetBytes($"application-route-v1\n{pid}\n{id}\n{domain}"));}
        finally{CryptographicOperations.ZeroMemory(raw);}
    }
    public static Request Create(string password,int pid,string host){
        if(!ExplicitPolicy.Valid(host))throw new InvalidDataException();
        var id=Request.Id();
        return new("application_route",id,Domain:host,Operation:Convert.ToHexString(Mac(password,id,pid,host)));
    }
    public static bool Valid(Request q,Caller caller,string? password){
        if(caller.Channel!="application"||password==null||!ExplicitPolicy.Valid(q.Domain)||
           q.RequestId is not {Length:32}||!q.RequestId.All(char.IsAsciiHexDigit)||
           q.Operation is not {Length:64}||!q.Operation.All(char.IsAsciiHexDigit)||
           q!=new Request("application_route",q.RequestId,Domain:q.Domain,Operation:q.Operation))return false;
        return CryptographicOperations.FixedTimeEquals(Convert.FromHexString(q.Operation),
            Mac(password,q.RequestId,caller.Pid,q.Domain!));
    }
}
