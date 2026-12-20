using System.Net;
using System.Net.Sockets;

namespace DshProxy.Core;

// Restrict the participating application's own DNS answers, before pinning
// a single address. Tunnel destinations are never resolved on this client.
public static class SessionAddress
{
    public static bool Permitted(IPAddress ip)=>ip.AddressFamily switch{
        AddressFamily.InterNetwork=>PersonalNode.IsPublicIpv4(ip.GetAddressBytes()),
        AddressFamily.InterNetworkV6=>ip.ScopeId==0&&!ip.IsIPv4MappedToIPv6&&PersonalNode.IsPublicCanonicalIpv6(ip.ToString()),
        _=>false
    };
    public static bool SafeSet(IPAddress[] addresses,IEnumerable<IPAddress> local)=>
        addresses.Length>0&&addresses.All(Permitted)&&!addresses.Intersect(local).Any();
}
