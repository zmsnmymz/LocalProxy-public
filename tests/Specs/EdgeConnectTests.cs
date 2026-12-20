using DshProxy.Core;
using Xunit;
namespace DshProxy.Specs;

public class EdgeConnectTests
{
    static string[] Rows(string addr)=>["CONNECT "+addr+" HTTP/1.1","Host: "+addr,"Proxy-Connection: keep-alive","User-Agent: Test"];
    [Theory]
    [InlineData("Example.Com:443",true)]
    [InlineData("x.example.com:443",true)]
    [InlineData("localhost:443",false)]
    [InlineData("a.localhost:443",false)]
    [InlineData("router.local:443",false)]
    [InlineData("router.home.arpa:443",false)]
    [InlineData("127.0.0.1:443",false)]
    [InlineData("192.168.1.1:443",false)]
    [InlineData("[::1]:443",false)]
    [InlineData("intranet:443",false)]
    [InlineData("example.com:80",false)]
    [InlineData("example.com:0443",false)]
    [InlineData("a@example.com:443",false)]
    [InlineData("example.com:443/foo",false)]
    [InlineData("example.com:443\r\nHost: evil",false)]
    public void Authority(string authority,bool valid){
        Assert.Equal(valid,EdgeConnect.TryParse(Rows(authority),out var h));
        Assert.Equal(valid?authority.ToLowerInvariant()[..^4]:"",h);
    }
    [Theory]
    [InlineData("Host: example.com:443")]
    [InlineData("Transfer-Encoding: chunked")]
    [InlineData("Proxy-Authorization: Basic dummy")]
    [InlineData("Content-Length: 0")]
    [InlineData("Bad Header: unsafe")]
    [InlineData("X: unsafe\r\nAuth: unsafe")]
    [InlineData(" Upgrade: websocket")]
    [InlineData("Cookie: dummy")]
    public void RejectAmbiguous(string extra)=>Assert.False(EdgeConnect.TryParse([..Rows("example.com:443"),extra],out _));
    [Fact]public void ExactRequest(){
        Assert.True(EdgeConnect.TryParse(["CONNECT example.com:443 HTTP/1.1","hOST: EXAMPLE.COM:443"],out _));
        Assert.False(EdgeConnect.TryParse([],out _));
        Assert.False(EdgeConnect.TryParse(["GET / HTTP/1.1","Host: example.com:443"],out _));
        Assert.False(EdgeConnect.TryParse(["CONNECT  example.com:443 HTTP/1.1","Host: example.com:443"],out _));
        Assert.False(EdgeConnect.TryParse(["CONNECT example.com:443 HTTP/1.1","Host: other.example:443"],out _));
        Assert.False(EdgeConnect.TryParse(["CONNECT example.com:443 HTTP/1.1"],out _));
        Assert.False(EdgeConnect.TryParse(Rows("example.com:40001"),out _));
    }
    [Theory]
    [InlineData("network","--type=utility --utility-sub-type=network.mojom.NetworkService",true)]
    [InlineData("renderer","--type=renderer --utility-sub-type=network.mojom.NetworkService",false)]
    [InlineData("audio","--type=utility --utility-sub-type=audio.mojom.AudioService",false)]
    [InlineData("near-match","--type=utility --utility-sub-type=network.mojom.NetworkService2",false)]
    [InlineData("duplicate-type","--type=utility --type=renderer --utility-sub-type=network.mojom.NetworkService",false)]
    [InlineData("duplicate-service","--type=utility --utility-sub-type=network.mojom.NetworkService --utility-sub-type=another",false)]
    [InlineData("missing-subtype","--type=utility",false)]
    public void RequireOneNetworkRole(string sample,string flags,bool allowed){
        Assert.NotEmpty(sample);
        Assert.Equal(allowed,EdgeConnect.NetworkRole(flags.Split(' ')));
    }
    [Fact]public void OneReplyPerTunnel(){
        var meter=new EdgeCounter();
        using(var flow=meter.Begin()){
            Assert.Equal(new EdgeCounter.Reading(1,0,0,1),meter.Snapshot());
            flow.Seen();flow.Seen();
            Assert.Equal(new EdgeCounter.Reading(1,1,0,0),meter.Snapshot());
        }
        using(meter.Begin()){}
        Assert.Equal(new EdgeCounter.Reading(2,1,1,0),meter.Snapshot());
    }
    [Fact]public void CloseAndReplyRace(){
        var meter=new EdgeCounter();
        Parallel.For(0,50,i=>{using var flight=meter.Begin();Parallel.Invoke(flight.Seen,flight.Dispose);});
        var s=meter.Snapshot();
        Assert.Equal(50,s.Started);Assert.Equal(50,s.WithReply+s.WithoutReply);Assert.Equal(0,s.Pending);
    }
}
