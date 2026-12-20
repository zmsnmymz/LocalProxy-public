using Xunit;

namespace DshProxy.Tests.Specs;

public class ExplicitRequestTests
{
    public static TheoryData<string[], bool> Cases => new()
    {
        { new[] { "CONNECT play.invalid:443 HTTP/1.1", "Host: play.invalid:443" }, true },
        { new[] { "CONNECT play.invalid:443 HTTP/1.1", "Host: PLAY.INVALID:443", "Proxy-Connection: keep-alive" }, true },
        { new[] { "CONNECT play.invalid:443 HTTP/1.1", "Host: play.invalid" }, true },
        { new[] { "CONNECT play.invalid:443 HTTP/1.0" }, true },
        { new[] { "GET play.invalid:443 HTTP/1.1", "Host: play.invalid:443" }, false },
        { new[] { "CONNECT play.invalid:443 HTTP/2.0", "Host: play.invalid:443" }, false },
        { new[] { "CONNECT HTTP/1.1", "Host: play.invalid:443" }, false },
        { new[] { "CONNECT play.invalid:443 HTTP/1.1" }, false },
        { new[] { "CONNECT play.invalid:443 HTTP/1.1", "Host: other.invalid:443" }, false },
        { new[] { "CONNECT play.invalid:443 HTTP/1.1", "Host: play.invalid:443", "Host: play.invalid:443" }, false },
        { new[] { "CONNECT play.invalid:443 HTTP/1.1", "Host: play.invalid:443", "Transfer-Encoding: chunked" }, false },
        { new[] { "CONNECT play.invalid:443 HTTP/1.1", "Host: play.invalid:443", "Content-Length: 5" }, false },
    };

    [Theory]
    [MemberData(nameof(Cases))]
    public void Valid_ChecksExplicitConnectShape(string[] rows, bool expected)
        => Assert.Equal(expected, DshProxy.Core.ExplicitRequest.Valid(rows));
}
