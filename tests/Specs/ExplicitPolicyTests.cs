using Xunit;
using DshProxy.Core;
using DshProxy.Runtime;
using System.Text.Json;

namespace DshProxy.Specs;
public sealed class ExplicitPolicyTests
{
    readonly ExplicitPolicy policy=new(Samples.Load(),false);

    [Theory]
    [InlineData("api.openai.com","dedicated")]
    [InlineData("auth0.com","dedicated")]
    [InlineData("chatgpt.com.other.net","general")]
    [InlineData("badopenai.com","general")]
    [InlineData("assets.oaistatic.com","dedicated")]
    [InlineData("sora.com","dedicated")]
    [InlineData("cdn.oaiusercontent.com","dedicated")]
    [InlineData("store.steampowered.com","general")]
    [InlineData("login.steampowered.com","general")]
    [InlineData("steamcommunity.com","general")]
    [InlineData("cdn.steamcontent.com","reject")]
    [InlineData("example.com","general")]
    [InlineData("localhost","reject")]
    [InlineData("internal.local","reject")]
    [InlineData("127.0.0.1","reject")]
    [InlineData("api.openai.com:443","reject")]
    [InlineData("www.bilibili.com","reject")]
    [InlineData("service.ai.invalid","general")]
    public void ExplicitMatchesProgramScope(string name,string action){
        Assert.Equal(action,policy.Decide(name,[],true).Action);
        if(action=="dedicated")Assert.Equal("reject",policy.Decide(name,[],false).Action);
    }
    [Fact]public void AllProtectedRulesPrecedeOrdinaryAndCannotBeOverridden(){
        var full=policy.Compile(true,null,[0,1]);var empty=policy.Compile(false,null,[0,1]);
        foreach(var domain in Policy.Protected){
            Assert.Contains("DOMAIN-SUFFIX,"+domain+",Dedicated",full);
            Assert.Contains("DOMAIN-SUFFIX,"+domain+",REJECT",empty);
            Assert.False(policy.Accept(new(domain,"suffix")));Assert.False(policy.Accept(new("x."+domain,"exact")));
            Assert.Equal("dedicated",policy.Decide(domain,[new(domain,"exact")],true).Action);
        }
        Assert.DoesNotContain(full,r=>r.Contains(",DIRECT"));
        Assert.Equal("MATCH,REJECT",full[^1]);
    }
    [Fact]public void FixtureTranslationCannotLeakIntoRealProfile(){
        var lab=new ExplicitPolicy(Samples.Load(),true);
        Assert.Throws<InvalidOperationException>(()=>lab.Compile(true,null,[]));
        Assert.Throws<InvalidOperationException>(()=>policy.Compile(true,new Dictionary<string,int>(),[]));
        Assert.Throws<InvalidOperationException>(()=>lab.Compile(true,new Dictionary<string,int>{{"openai.com",21121}},[]));
        Assert.Equal("dedicated",lab.Decide(ExplicitPolicy.Private,[],true).Action);
        Assert.Equal("general",lab.Decide(ExplicitPolicy.Similar,[],true).Action);
    }
    [Fact]public void DuplicateNamesMatchStoreCaseFolding(){
        var sample=PersonalNode.Create("NodeOne","first.harness.net","443","synthetic","first.harness.net","");
        var imported=NodeFile.Parse("proxies:\n  - {name: nodeone, type: hysteria2, server: second.harness.net, port: 443, password: synthetic, sni: second.harness.net}",[sample]);
        Assert.Equal("duplicate",Assert.Single(imported).Code);
    }
    [Fact]public void ExactAndSuffixAreDistinct(){
        var exact=new Block("ordinary.invalid","exact");
        Assert.True(policy.Accept(exact));
        Assert.Equal("general",policy.Decide("sub.ordinary.invalid",[exact],true).Action);
        Assert.Equal("reject",policy.Decide("sub.ordinary.invalid",[exact with {Kind="suffix"}],true).Action);
        Assert.False(policy.Accept(exact with{Kind="proxy"}));
    }
    [Theory]
    [InlineData("{\"method\":\"status\",\"requestId\":\"a\",\"command\":\"x\"}")]
    [InlineData("{\"method\":\"apply\",\"requestId\":\"a\",\"requestId\":\"b\"}")]
    [InlineData("{\"method\":\"plan\",\"requestId\":\"a\",\"version\":\"1\"}")]
    [InlineData("{\"method\":\"plan\",\"requestId\":\"a\",\"file\":\"x\"}")]
    public void ProtocolRejectsUnexpectedInputs(string json)=>Assert.Throws<JsonException>(()=>JsonSerializer.Deserialize<Request>(json,Request.Format));
    [Fact]public void ReplyHasStableIdentityAndNoConfiguration(){
        var q=new Request("explain","one",Domain:"sensitive.example");
        var response=Request.Reply(q,"ok",instance:"abc",version:7,generation:2);
        Assert.DoesNotContain(q.Domain!,response);var r=JsonSerializer.Deserialize<JsonElement>(response);
        Assert.Equal(1,r.GetProperty("protocol").GetInt32());Assert.Equal(7,r.GetProperty("version").GetInt32());
        Assert.Equal(2,r.GetProperty("generation").GetInt32());Assert.Equal("one",r.GetProperty("requestId").GetString());
        Assert.False(Request.IsId("raw@value"));Assert.False(Request.IsId(new string('a',49)));
    }
}
