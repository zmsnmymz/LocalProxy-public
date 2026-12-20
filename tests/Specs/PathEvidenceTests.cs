using Xunit;
using DshProxy.Core;
namespace DshProxy.Specs;

public class PathEvidenceTests
{
    [Theory]
    [InlineData(null,"unknown")]
    [InlineData(-1L,"unknown")]
    [InlineData(0L,"recent")]
    [InlineData(59999L,"recent")]
    [InlineData(60000L,"stale")]
    [InlineData(long.MaxValue,"stale")]
    public void ProbeAgeIsNotAClaimOfCurrentHealth(long? age,string result)
        =>Assert.Equal(result,PathEvidence.Probe(age));

    [Theory]
    [InlineData(null,null,false,"unknown")]
    [InlineData(100L,null,false,"response_seen")]
    [InlineData(59999L,null,false,"response_seen")]
    [InlineData(60000L,null,false,"idle")]
    [InlineData(long.MaxValue,null,false,"idle")]
    [InlineData(null,7999L,false,"waiting")]
    [InlineData(null,8000L,false,"no_reply")]
    [InlineData(null,null,true,"no_reply")]
    [InlineData(0L,8000L,false,"mixed")]
    [InlineData(59999L,null,true,"mixed")]
    [InlineData(60000L,8000L,false,"no_reply")]
    [InlineData(60000L,1L,false,"waiting")]
    [InlineData(60000L,null,true,"no_reply")]
    [InlineData(-10L,null,true,"unknown")]
    [InlineData(0L,-1L,false,"unknown")]
    [InlineData(0L,0L,false,"response_seen")]
    public void OnlyPayloadCanContributeEvidence(long? age,long? wait,bool ended,string result)
        =>Assert.Equal(result,PathEvidence.Traffic(age,wait,ended));
}
