using DshProxy.Core;
using DshProxy.Runtime;
using System.Net;
using Xunit;

namespace DshProxy.Specs;
public class SessionAddressTests
{
    [Theory]
    [InlineData("0.0.0.0")]
    [InlineData("127.0.0.2")]
    [InlineData("10.10.1.1")]
    [InlineData("169.254.169.254")]
    [InlineData("172.16.0.1")]
    [InlineData("172.31.255.255")]
    [InlineData("192.168.1.1")]
    [InlineData("100.64.0.1")]
    [InlineData("198.18.1.3")]
    [InlineData("224.0.0.1")]
    [InlineData("255.255.255.255")]
    [InlineData("192.0.2.111")]
    [InlineData("203.0.113.7")]
    [InlineData("::1")]
    [InlineData("::")]
    [InlineData("fd00::12")]
    [InlineData("ff02::1")]
    [InlineData("fe80::1%14")]
    [InlineData("::ffff:1.1.1.1")]
    [InlineData("::ffff:127.0.0.1")]
    [InlineData("64:ff9b::7f00:1")]
    [InlineData("2001:db8::10")]
    [InlineData("2002:7f00:1::")]
    [InlineData("2606:4700:4700::1111%7")]
    public void UnsafeEvenWithAnotherGoodAnswer(string address){
        var ip=IPAddress.Parse(address);
        Assert.False(SessionAddress.Permitted(ip));
        Assert.False(SessionAddress.SafeSet([IPAddress.Parse("1.1.1.1"),ip],[]));
    }
    [Theory]
    [InlineData("1.1.1.1")]
    [InlineData("8.8.8.8")]
    [InlineData("2606:4700:4700::1111")]
    public void GlobalUnlessAssignedLocally(string address){
        var ip=IPAddress.Parse(address);
        Assert.True(SessionAddress.SafeSet([ip],[IPAddress.Loopback]));
        Assert.False(SessionAddress.SafeSet([ip],[ip]));
        Assert.False(SessionAddress.SafeSet([],[]));
    }
    [Fact]
    public void ProofCannotBeRepurposed(){
        var caller=new Caller("application",127,1);
        string key=Request.Id();
        var q=SessionQuery.Create(key,caller.Pid,"a.invalid");
        Assert.True(SessionQuery.Valid(q,caller,key));
        Assert.DoesNotContain(key,Request.Json(q));
        Assert.False(SessionQuery.Valid(q,caller,null));
        Assert.False(SessionQuery.Valid(q,caller,Request.Id()));
        Assert.False(SessionQuery.Valid(q,caller with{Pid=128},key));
        foreach(string channel in new[]{"cli","mcp","desktop"})
            Assert.False(SessionQuery.Valid(q,caller with{Channel=channel},key));
        foreach(var forged in new[]{q with{Method="apply"},q with{RequestId=Request.Id()},q with{Domain="b.invalid"},
            q with{Domain="127.0.0.1"},q with{Operation=""},q with{Action="connect"},q with{Version=0},q with{Path="entry"}})
            Assert.False(SessionQuery.Valid(forged,caller,key));
    }
}
