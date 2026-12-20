using System.Text.Json;

namespace DshProxy.Core;

// Offline intended route, never permission to open a socket. No lease input.
// The proxy tokens in the rehearsal identify distinct non-forwarding counters.
public static class PacPlan
{
    public sealed record Choice(string Action,string Rule);
    public static Choice Decide(Policy policy,string host,Block[]? blocks=null){
        var h=Host.Parse(host);
        if(h.Kind==HostKind.Invalid)return new("refuse","invalid");
        if(h.Local)return new("native","LOCAL");
        if(h.Kind!=HostKind.Domain)return new("general","numeric");
        var verdict=new AppPolicy(policy).Decide(h.Name,blocks??[],true,true);
        return new(verdict.Action=="reject"?"refuse":verdict.Action,verdict.Rule);
    }
    public static string Candidate(Policy policy,int general,int dedicated,int deny,Block[] blocks){
        int[] ports=[general,dedicated,deny];
        if(ports.Any(n=>n is <20000 or >65535)||ports.Distinct().Count()!=3)
            throw new InvalidDataException("counter ports");
        var guard=new ExplicitPolicy(policy,false);
        if(blocks.Length>64||blocks.Any(b=>!guard.Accept(b)))throw new InvalidDataException("block");
        var rows=new List<object[]>();
        foreach(var b in blocks)rows.Add([b.Kind=="exact",new[]{b.Domain.ToLowerInvariant()},"B"]);
        rows.Add([false,new[]{"localhost","internal","home.arpa"},"B"]);
        foreach(var r in policy.Rules){
            var kind=r.Id=="AI"?"P":r.Core==Route.Dedicated||r.Desktop==Pac.P?"B":
                AppPolicy.Native(r)?"D":r.Core==Route.General?"F":"B";
            rows.Add([r.Exact,r.Domains,kind]);
        }
        // FALLBACK is the shared template's default token. It designates one
        // counter only, without a second directive or implicit DIRECT option.
        return $"var STRICT_NAME=true, ONLY=\"PROXY 127.0.0.1:{dedicated}\", FALLBACK=\"PROXY 127.0.0.1:{general}\", BLOCK=\"PROXY 127.0.0.1:{deny}\";\n"+
            $"var RULES={JsonSerializer.Serialize(rows)};\n"+Compiler.PacBody;
    }
}
