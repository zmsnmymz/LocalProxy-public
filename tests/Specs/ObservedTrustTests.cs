using DshProxy.Runtime;
using System.Text.Json;
using Xunit;

namespace DshProxy.Specs;
public class ObservedTrustTests
{
    static JsonElement Json(string json)=>JsonSerializer.Deserialize<JsonElement>(json);
    static LiveView Frame(string name,string chain,string source){
        var catalog=Catalog.Read(new(),Json("""
        {"rules":[{"type":"DomainSuffix","proxy":"P","payload":"openai.com"},{"type":"DomainSuffix","proxy":"Q","payload":"steamcommunity.com"}]}
        """));
        catalog.SetGroups(Json("""
        {"proxies":[{"name":"P","all":["Middle"],"now":"Middle"},{"name":"Middle","all":["X","P","Z"],"now":"X"},
        {"name":"Q","all":["Y"],"now":"Y"}]}
        """));
        return catalog.Project(Samples.Load(),Json("{\"downloadTotal\":1,\"uploadTotal\":1,\"connections\":[{\"metadata\":{\"host\":\""+name+
            "\",\"process\":\"codex.exe\"},\"chains\":"+chain+",\"rule\":\""+source+"\"}]}"),default);
    }
    [Fact] public void SnapshotSelectionIsNotProofOfActiveLeaf(){
        var v=Frame("api.openai.com","[\"Z\",\"Middle\",\"P\"]","DomainSuffix");
        Assert.Equal(1,v.Counts.Same);
        Assert.Equal("节点 02 × 1",v.Distribution("专用组"));
        Assert.EndsWith("节点 01",v.Groups.Single(g=>g.Name=="专用组").Selected);
        Assert.Equal("未观测到",v.Distribution("通用组"));
        Assert.Equal("程序名推测",v.Apps[0].ApplicationConfidence);
        Assert.Equal("仅出口类别明确",v.Apps[0].PolicyConfidence);
    }
    [Theory]
    [InlineData("[\"Y\",\"P\"]")]
    [InlineData("[\"X\",\"missing\",\"P\"]")]
    [InlineData("[\"X\",\"P\",\"P\"]")]
    public void UnprovenMembershipAndCyclesAreNotAgreements(string chain){
        var v=Frame("api.openai.com",chain,"DomainSuffix");
        Assert.Equal(1,v.Counts.Insufficient);
        Assert.Equal("AI",v.Apps[0].Code);
    }
    [Theory]
    [InlineData("Match")]
    [InlineData("DomainSuffix")]
    [InlineData("GeoSite")]
    [InlineData("ProcessName")]
    public void LabelsAndProcessHintsCannotManufactureAResult(string label){
        var v=Frame("unbound.invalid","[\"X\",\"P\"]",label);
        Assert.Equal(1,v.Counts.Insufficient);
        Assert.Equal("未知",v.Apps[0].Expected);
        Assert.Equal("策略未知",v.Apps[0].PolicyConfidence);
        Assert.Equal("程序名推测",v.Apps[0].ApplicationConfidence);
    }
}
