using DshProxy.Core;
namespace DshProxy.Runtime;

public sealed record SyntheticCase(int Index, IndependentInput Input, string PriorKind, Route PriorExit);
public static class SyntheticBaseline
{
    public static IEnumerable<SyntheticCase> Cases(){
        Host H(string name)=>Host.Parse(name);
        for(int i=1;i<=25;i++)yield return new(i,new(H($"sample{i}.openai.com")),"域名后缀",Route.Dedicated);
        for(int i=26;i<=45;i++){
            var host=i switch{26=>default,27=>H("192.0.2.41"),_=>H($"plain{i}.invalid")};
            yield return new(i,new(host),"最终兜底",Route.General);
        }
        for(int i=46;i<=53;i++)yield return new(i,new(H($"unit{i}.sites.invalid"),Sites:
            i%2==0?null:SiteFixture.Pinned with{Version="v2"}),"站点库",Route.Direct);
    }
    public static (Candidate Candidate,Difference Result) Evaluate(Policy p,SyntheticCase c){
        var own=Independent.Decide(p,c.Input);
        return (own,!own.Certain || c.PriorExit is Route.Unknown or Route.Regional?Difference.Insufficient:
            own.Exit==c.PriorExit?Difference.Same:Difference.Unexplained);
    }
    public static string Csv(Policy p){
        var rows=Cases().Select(c=>{
            var (own,diff)=Evaluate(p,c);
            return $"{c.Index},{c.PriorKind},{c.PriorExit},{own.Code},{own.Caption},{own.Evidence},{Passive.Category(diff)}";
        });
        return "合成编号,对照来源,对照类别,V2编号,独立类别,判断依据,对照结果\n"+string.Join("\n",rows);
    }
}
