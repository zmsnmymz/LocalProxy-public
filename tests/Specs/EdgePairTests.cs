using DshProxy.Core;
using Xunit;

namespace DshProxy.Specs;

public class EdgePairTests
{
    const string A="159.0.4402.55", B="159.0.4402.72";
    const string E1="16A60FD58DC3AF1437ACD28130F0B14E5BDEFFB270AB2BEBF2BE5B40CDF7FF43";
    const string L1="3D6AFD3CF1F3ACA01482162A7BCA5BB1ABB258F7163264FC6F3ED4EB10695186";
    const string E2="1960E0E7094E8096FFB55AD6CE80CACE4CBACC1F7374425E712C5BB2920FDF88";
    const string L2="3AB0E5B509CB9D98ACDA4D144048AD60EB663D365AF7494ED9DECE8D133BFB45";

    [Theory]
    [InlineData(A,E1,A,L1,"ok")]
    [InlineData(B,E2,B,L2,"ok")]
    [InlineData(A,E1,A,L2,"library_hash")]
    [InlineData(B,E2,B,L1,"library_hash")]
    [InlineData(A,E2,A,L1,"executable_hash")]
    [InlineData(B,E1,B,L2,"executable_hash")]
    [InlineData(A,E1,B,L2,"library_version")]
    [InlineData(B,E2,A,L1,"library_version")]
    [InlineData(A,null,A,L1,"executable_hash")]
    [InlineData(B,E2,null,L2,"library_version")]
    [InlineData(B,E2,B,null,"library_hash")]
    [InlineData(B,E2,B,L2+" ","library_hash")]
    [InlineData(A,E1+"0",A,L1,"executable_hash")]
    public void ExactBuild(string image,string? imageHash,string? dll,string? dllHash,string reason)=>
        Assert.Equal(reason,EdgePair.Match(image,imageHash,dll,dllHash));

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("159.0.4402.072")]
    [InlineData("159.0.4402.73")]
    [InlineData("159.0.4402.72 ")]
    [InlineData("../159.0.4402.55")]
    public void UnknownCannotSelectLibrary(string? version){
        Assert.False(EdgePair.Known(version));
        Assert.Equal("version_unsupported",EdgePair.Match(version,E1,version,L1));
    }
}
