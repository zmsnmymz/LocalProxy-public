namespace DshProxy.Core;

// Generated after the application has started. Only the synthetic station
// understands these aliases. No real address resolution or portable PAC.
public static class SessionFixture
{
    public static IEnumerable<string> Zones=>["bilibili.com.invalid","store.steampowered.com.invalid",
        "steamcontent.com.invalid","ai.invalid","steamcommunity.com.invalid","unknown.invalid"];
    public static string Kind(string host){
        int dot=host.IndexOf('.');
        if(dot!=16||!host.StartsWith("v16-",StringComparison.Ordinal)||!host[4..dot].All(char.IsAsciiHexDigit))return "";
        return host[(dot+1)..] switch{
            "bilibili.com.invalid"=>"cn","store.steampowered.com.invalid"=>"store",
            "steamcontent.com.invalid"=>"download","ai.invalid"=>"ai",
            "steamcommunity.com.invalid"=>"community","unknown.invalid"=>"unknown",_=>""
        };
    }
    public static string Carrier(string host)=>Kind(host) switch{
        "ai"=>ExplicitPolicy.Private,"store"=>"store.steampowered.com.invalid",
        "unknown" or "community"=>ExplicitPolicy.Ordinary,_=>host
    };
}
