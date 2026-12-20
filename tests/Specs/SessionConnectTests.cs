using DshProxy.Core;
using Xunit;
namespace DshProxy.Specs;
public sealed class SessionConnectTests
{
    const string Request="CONNECT Site.Invalid:443 HTTP/1.1", Header="Host: site.invalid";
    [Theory]
    [InlineData("Host: SITE.INVALID:443","Connection: keep-alive")]
    [InlineData("host: site.invalid","proxy-connection: Keep-Alive")]
    public void Scope(string h,string keep){
        Assert.True(SessionConnect.TryParse([Request,h,keep],443,out var name));
        Assert.Equal("site.invalid",name);
    }
    [Theory]
    [InlineData("User-Agent: x")]
    [InlineData("Authorization: test")]
    [InlineData("Proxy-Authorization: test")]
    [InlineData("x-info: x")]
    [InlineData("Content-Length: 0")]
    [InlineData("Cookie: x")]
    [InlineData("Upgrade: x")]
    [InlineData("Connection: close")]
    [InlineData("Host: SITE.INVALID")]
    [InlineData("Proxy-Connection: keep-alive")]
    [InlineData("Transfer-Encoding: chunked")]
    public void RejectExtra(string extra){
        Assert.False(SessionConnect.TryParse([Request,Header,"proxy-connection: Keep-Alive",extra],443,out var name));
        Assert.Empty(name);
    }
    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("10.1.2.3")]
    [InlineData("[::1]")]
    [InlineData("office.internal")]
    [InlineData("office.home.arpa")]
    [InlineData("site.localhost")]
    [InlineData("local")]
    [InlineData("user@site.invalid")]
    public void RejectNames(string name){
        Assert.False(SessionConnect.TryParse([$"CONNECT {name}:443 HTTP/1.1","Host: "+name],443,out _));
    }
    [Fact]
    public void RequireExplicitPortAndAuthority(){
        string[] test=["CONNECT site.invalid:40100 HTTP/1.1","Host: site.invalid:40100"];
        Assert.True(SessionConnect.TryParse(test,40100,out _));
        Assert.False(SessionConnect.TryParse(test,443,out _));
        Assert.False(SessionConnect.TryParse([Request,"Host: example.invalid"],443,out _));
        Assert.False(SessionConnect.TryParse(["GET http://site.invalid/ HTTP/1.1",Header],443,out _));
        Assert.False(SessionConnect.TryParse(["CONNECT site.invalid:443 HTTP/1.0",Header],443,out _));
        Assert.False(SessionConnect.TryParse([Request],443,out _));
    }
}
