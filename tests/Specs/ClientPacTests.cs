using DshProxy.Core;
using DshProxy.Runtime;
using Xunit;
namespace DshProxy.Specs;

public sealed class ClientPacTests
{
    static readonly Policy Aliases=ClientPac.Fixture(Samples.Load());
    [Theory]
    [InlineData("DIRECT","native")]
    [InlineData("127.0.0.1:20000","general")]
    [InlineData("127.0.0.1:65535","dedicated")]
    [InlineData("127.0.0.1:20001","refuse")]
    [InlineData("direct","refuse")]
    [InlineData("127.0.0.1:020000","refuse")]
    [InlineData("127.0.0.1:65534","refuse")]
    [InlineData("127.0.0.2:20000","refuse")]
    [InlineData("localhost:20000","refuse")]
    [InlineData("127.0.0.1:65535; DIRECT","refuse")]
    [InlineData("DIRECT ","refuse")]
    [InlineData("","refuse")]
    public void Strict(string input,string want)=>
        Assert.Equal(want,ClientPac.Match([input],0,20000,65535,20001));

    [Theory]
    [InlineData(20000,20001,20002,1)]
    [InlineData(20000,20000,20002,0)]
    [InlineData(20000,20001,20001,0)]
    [InlineData(20000,20001,20000,0)]
    [InlineData(19999,20001,20002,0)]
    [InlineData(20000,65536,20002,0)]
    [InlineData(20000,20001,-1,0)]
    public void NoGuess(int g,int a,int d,int error)=>
        Assert.Equal("refuse",ClientPac.Match(["DIRECT"],(uint)error,g,a,d));

    [Fact]
    public void NoFallback(){
        foreach(string[] x in new string[][]{[],["DIRECT","DIRECT"],["127.0.0.1:20001","DIRECT"],["DIRECT","127.0.0.1:20000"]})
            Assert.Equal("refuse",ClientPac.Match(x,0,20000,20001,20002));
    }
    [Theory]
    [InlineData("bilibili.com.invalid",true)]
    [InlineData("steamcontent.com.invalid",true)]
    [InlineData("ai.invalid",false)]
    [InlineData("unknown.invalid",false)]
    [InlineData("steamcommunity.com.invalid",false)]
    [InlineData("store.steampowered.com.invalid",false)]
    [InlineData("bilibili.com",false)]
    [InlineData("*",false)]
    public void ClosedSet(string zone,bool admitted)=>
        Assert.Equal(admitted,ClientPac.NativeZone(Aliases,zone,[]));

    [Theory]
    [InlineData("x.bilibili.com.invalid","exact",false)]
    [InlineData("bilibili.com.invalid","exact",false)]
    [InlineData("BILIBILI.COM.invalid","suffix",false)]
    [InlineData("bilibili.com.invalid.other.invalid","suffix",true)]
    [InlineData("other.invalid","bad",false)]
    public void Exception(string name,string kind,bool ok)=>
        Assert.Equal(ok,ClientPac.NativeZone(Aliases,"bilibili.com.invalid",[new(name,kind)]));

    [Fact]
    public void OneChildDisqualifiesEntireBypass(){
        var r=Aliases.Rules[0] with{Domains=["protected.bilibili.com.invalid"]};
        var mixed=Aliases with{Rules=[r,..Aliases.Rules]};
        Assert.False(ClientPac.NativeZone(mixed,"bilibili.com.invalid",[]));
        Assert.True(ClientPac.NativeZone(mixed,"steamcontent.com.invalid",[]));
    }
}
