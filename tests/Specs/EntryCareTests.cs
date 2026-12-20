using DshProxy.Core;
using Xunit;
namespace DshProxy.Specs;

public class EntryCareTests
{
    [Theory]
    [InlineData(false,false,false,"replace_settings","replace_settings")]
    [InlineData(false,false,true,"same_key_if_unchanged","check_port_and_owner_first")]
    [InlineData(true,false,false,"replace_settings","replace_settings")]
    [InlineData(true,false,true,"same_desktop_and_process","replace_settings")]
    [InlineData(true,true,false,"replace_settings","replace_trust_pin_and_password")]
    [InlineData(true,true,true,"same_desktop_and_process","replace_trust_pin_and_password")]
    public void RestartAndReconnectAreDifferent(bool automatic,bool secure,bool saved,string reconnect,string restart){
        var advice=EntryCare.Describe(automatic,secure,saved);
        Assert.Equal(reconnect,advice.Reconnect);
        Assert.Equal(restart,advice.AfterExit);
        Assert.Equal("replace_settings",advice.ChangedPort);
        Assert.Equal("unknown",advice.ClientVerification);
        Assert.Equal(secure?"https":"http",advice.Scheme);
        Assert.Equal(secure?"require_private_trust_and_pin":"none",advice.Identity);
        Assert.Equal(secure?"stop_or_keep_pinned":"clear_proxy_or_close_app",advice.BeforeStop);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void NoImplicitUpgradeForOrdinaryHttp(bool saved)=>
        Assert.Throws<ArgumentException>(()=>EntryCare.Describe(false,true,saved));
}
