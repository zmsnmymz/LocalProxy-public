using System.Text.Json;
using DshProxy.Runtime;
using Xunit;
namespace DshProxy.Specs;

public class AgentSecretTests
{
    static Request Parse(string input)=>JsonSerializer.Deserialize<Request>(input,Request.Format)!;
    [Fact]
    public void StatusIsStillAvailable()=>Assert.Equal("status",Parse("""{"method":"status","requestId":"sample"}""").Method);
    [Fact]
    public void OnlyThePlanIdIsRequiredForApply()=>Assert.Equal("demo",Parse("""{"method":"apply","requestId":"once","plan":"demo"}""").Plan);

    [Theory]
    [InlineData("password")]
    [InlineData("entryKey")]
    [InlineData("appKey")]
    [InlineData("basic")]
    [InlineData("credential")]
    [InlineData("secret")]
    [InlineData("proxyAuthorization")]
    [InlineData("server")]
    public void NoAgentCredentialOrTargetField(string name){
        var request=$$"""{"method":"apply","plan":"demo","requestId":"once","{{name}}":"fixture"}""";
        Assert.Throws<JsonException>(()=>Parse(request));
    }

    [Fact]
    public void RejectDuplicateMethod()=>Assert.Throws<JsonException>(()=>
        Parse("""{"method":"status","method":"apply","requestId":"demo"}"""));
    [Fact]
    public void NoNumericRequestId()=>Assert.Throws<JsonException>(()=>
        Parse("""{"method":"status","requestId":1}"""));
}
