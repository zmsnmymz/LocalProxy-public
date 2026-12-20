using DshProxy.Core;
using Xunit;

namespace DshProxy.Specs;
public class CurlBatchPolicyTests
{
    static string Decide(string host)=>host switch{
        "public.invalid" or "two.invalid"=>"native",
        "x.public.invalid" or "protected.invalid"=>"dedicated",
        "y.public.invalid" or "denied.invalid"=>"reject",
        "z.public.invalid"=>"general",_=>"general"};
    [Fact]
    public void OneBypassForTheClosedSet(){
        Assert.True(CurlBatchPolicy.TryPlan(["HTTPS://PUBLIC.invalid/a","https://two.invalid:443/b",
            "https://public.invalid/a","https://protected.invalid","https://denied.invalid",
            "https://notpublic.invalid","https://public.invalid.more.invalid"],Decide,out var s));
        Assert.Equal("public.invalid,two.invalid",s);
        Assert.True(CurlBatchPolicy.TryPlan(["https://protected.invalid","https://denied.invalid"],Decide,out s));
        Assert.Empty(s);
    }
    [Theory]
    [InlineData("x")]
    [InlineData("y")]
    [InlineData("z")]
    public void NoSuffixEscapeEitherOrder(string sub){
        var list=new[]{"https://public.invalid","https://"+sub+".public.invalid"};
        foreach(var pair in new[]{list,list.Reverse().ToArray()}){
            Assert.False(CurlBatchPolicy.TryPlan(pair,Decide,out var s));
            Assert.Empty(s);
        }
    }
    [Fact]
    public void UnstableOrUnknownMustNotBeNative(){
        int n=0;
        Assert.False(CurlBatchPolicy.TryPlan(["https://a.invalid","https://A.invalid"],_=>n++==0?"native":"reject",out var s));
        Assert.Empty(s);
        Assert.False(CurlBatchPolicy.TryPlan(["https://public.invalid"],_=>"unknown",out s));
        Assert.Empty(s);
    }
    [Theory]
    [InlineData(0,false)]
    [InlineData(1,true)]
    [InlineData(16,true)]
    [InlineData(17,false)]
    public void Bound(int count,bool ok)=>Assert.Equal(ok,CurlBatchPolicy.TryPlan(
        Enumerable.Repeat("https://public.invalid",count).ToArray(),Decide,out _));
    [Theory]
    [InlineData("http://public.invalid/")]
    [InlineData("https://public.invalid:8080/")]
    [InlineData("https://name@public.invalid/")]
    [InlineData("https://public.invalid\\@other.invalid/")]
    [InlineData("https://public.invalid/#anchor")]
    [InlineData("https://public.invalid/a\"")]
    [InlineData("https://public.invalid/a\nurl=bad")]
    [InlineData("https://public.invalid/a\r")]
    [InlineData("https://public.invalid/a\t")]
    [InlineData("https://public.invalid/a b")]
    [InlineData("https://public.invalid/中")]
    [InlineData("https://public.invalid./")]
    [InlineData("https://*.invalid/")]
    [InlineData("https://127.0.0.1/")]
    [InlineData("https://0x7f.1/")]
    [InlineData("https://[::1]/")]
    [InlineData("https://public.invalid%00.other.invalid/")]
    [InlineData("https://public.invalid:0443/")]
    [InlineData("https:///public.invalid")]
    [InlineData("https://public.invalid,protected.invalid")]
    public void NeverAcceptSettingsOrAmbiguousAuthority(string bad){
        Assert.False(CurlBatchPolicy.TryPlan(["https://public.invalid",bad],Decide,out var s));
        Assert.Empty(s);
    }
}
