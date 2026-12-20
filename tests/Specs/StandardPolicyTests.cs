using DshProxy.Core;
using DshProxy.Runtime;
using Xunit;
namespace DshProxy.Specs;
public class StandardPolicyTests
{
    static readonly AppPolicy Policy=new(Samples.Load());
    [Theory]
    [InlineData("www.bilibili.com","relay")]
    [InlineData("cdn.steamcontent.com","relay")]
    [InlineData("auth.gaijinent.com","relay")]
    [InlineData("nested.xz.pphimalayanrt.com","relay")]
    [InlineData("store.steampowered.com","general")]
    [InlineData("steamcommunity.com","general")]
    [InlineData("unclassified.invalid","general")]
    [InlineData("chatgpt.com.other.invalid","general")]
    [InlineData("api.openai.com","dedicated")]
    [InlineData("chatgpt.com","dedicated")]
    [InlineData("localhost","reject")]
    [InlineData("127.0.0.1","reject")]
    [InlineData("host.local","reject")]
    [InlineData("hidden.internal","reject")]
    [InlineData("host.home.arpa","reject")]
    [InlineData("::1","reject")]
    [InlineData("10.0.0.1","reject")]
    [InlineData("user@example.invalid","reject")]
    [InlineData("site.invalid:9090","reject")]
    public void OnlyNativeCanBecomeRelay(string name,string expected){
        var v=Policy.DecideStandard(name,[],true,true);
        Assert.Equal(expected,v.Action);
        Assert.Equal(expected=="relay"?"native":expected,Policy.Decide(name,[],true,true).Action);
        Assert.Equal(expected=="general"?"reject":expected,Policy.DecideStandard(name,[],false,true).Action);
        Assert.Equal(expected=="dedicated"?"reject":expected,Policy.DecideStandard(name,[],true,false).Action);
        Assert.Equal("reject",Policy.DecideStandard(name,[new(name,"exact")],true,true).Action);
    }
}
