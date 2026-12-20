using System.Text.Json;
using DshProxy.Runtime;
using Xunit;

namespace DshProxy.Specs;

public sealed class DownloadPathTests
{
    [Theory]
    [InlineData(null)]
    [InlineData("kernel")]
    [InlineData("entry")]
    public void PreviewAndOperationPreserveExactPath(string? path){
        var plan=new Request("plan","preview",2,"download","general","V4",Family:"IPv4",Sample:"1MB",Path:path);
        var execute=new Request("probe","run",Plan:"approved",Path:path);
        foreach(var message in new[]{plan,execute}){
            var actual=JsonSerializer.Deserialize<Request>(Request.Json(message),Request.Format);
            Assert.Equal(message,actual);
            Assert.NotEqual(message with{Path=path=="entry"?"kernel":"entry"},actual);
        }
    }

    [Theory]
    [InlineData("\"path\":\"entry\",\"path\":\"kernel\"")]
    [InlineData("\"path\":true")]
    [InlineData("\"path\":[\"kernel\",\"entry\"]")]
    [InlineData("\"Path\":\"entry\"")]
    [InlineData("\"path\":\"entry\",\"authority\":\"fixed.invalid\"")]
    [InlineData("\"path\":\"entry\",\"password\":\"synthetic\"")]
    public void NoAmbiguousPathOrExtraTargetFields(string fields){
        var json="{\"method\":\"plan\",\"requestId\":\"plan1\",\"action\":\"download\","+fields+"}";
        Assert.Throws<JsonException>(()=>JsonSerializer.Deserialize<Request>(json,Request.Format));
    }
}
