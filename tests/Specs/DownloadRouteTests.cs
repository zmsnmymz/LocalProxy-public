using Xunit;
using DshProxy.Core;
using DshProxy.Runtime;

namespace DshProxy.Specs;
public sealed class DownloadRouteTests
{
    const int DownloadPort=24001, ProbePort=24002, OrdinaryPort=24003, AiPort=24004;

    static readonly IReadOnlyDictionary<string,int> Ports=new Dictionary<string,int>{
        [ExplicitPolicy.Download]=DownloadPort,
        ["probe.invalid"]=ProbePort,
        [ExplicitPolicy.Ordinary]=OrdinaryPort,
        [ExplicitPolicy.Private]=AiPort,
    };

    readonly ExplicitPolicy policy=new(Samples.Load(),true);

    static string Constraint(int port)=>$"(NETWORK,TCP),(IP-CIDR,127.0.0.1/32,no-resolve),(DST-PORT,{port})";
    static string ProbeRule(int port,int probe)=>$"AND,({Constraint(port)},(IN-USER,probe{probe})),Line{probe}";
    static string PlainRule(int port,string group)=>$"AND,({Constraint(port)}),{group}";
    static string[] RowsFor(string[] rows,int port)=>rows.Where(r=>r.Contains($"(DST-PORT,{port})",StringComparison.Ordinal)).ToArray();

    [Fact]public void DownloadPortUsesProbeLinesThenChoice(){
        var rows=policy.Compile(true,Ports,[0,2]);
        Assert.Equal(new[]{ProbeRule(DownloadPort,0),ProbeRule(DownloadPort,2),PlainRule(DownloadPort,"Choice")},RowsFor(rows,DownloadPort));
        Assert.Equal(new[]{ProbeRule(ProbePort,0),ProbeRule(ProbePort,2)},RowsFor(rows,ProbePort));
        Assert.DoesNotContain(RowsFor(rows,ProbePort),r=>r.Contains("Choice",StringComparison.Ordinal));
        Assert.Equal(new[]{PlainRule(OrdinaryPort,"Choice")},RowsFor(rows,OrdinaryPort));
        Assert.Equal(new[]{PlainRule(AiPort,"Dedicated")},RowsFor(rows,AiPort));
        Assert.Equal("MATCH,REJECT",rows[^1]);
    }

    [Fact]public void DecideDownloadUsesOrdinaryPathUnlessBlocked(){
        Assert.Equal("general",policy.Decide(ExplicitPolicy.Download,[],true).Action);
        var exact=policy.Decide(ExplicitPolicy.Download,[new(ExplicitPolicy.Download,"exact")],true);
        Assert.Equal("reject",exact.Action);
        Assert.Equal("user_exact",exact.Rule);
        var suffix=policy.Decide("sub."+ExplicitPolicy.Download,[new(ExplicitPolicy.Download,"suffix")],true);
        Assert.Equal("reject",suffix.Action);
        Assert.Equal("user_suffix",suffix.Rule);
    }

    [Fact]public void NonTestCompileDoesNotIncludeFixtureDomainsOrPorts(){
        var rows=new ExplicitPolicy(Samples.Load(),false).Compile(true,null,[0,2]);
        Assert.DoesNotContain(rows,r=>ExplicitPolicy.FixtureHosts.Any(h=>r.Contains(h,StringComparison.Ordinal)));
        foreach(var port in Ports.Values)
            Assert.DoesNotContain(rows,r=>r.Contains($"(DST-PORT,{port})",StringComparison.Ordinal));
        Assert.Equal("MATCH,REJECT",rows[^1]);
    }
}
