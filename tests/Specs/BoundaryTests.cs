using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using DshProxy.Runtime;
using DshProxy.Core;
using Xunit;

namespace DshProxy.Specs;

public sealed class BoundaryTests
{
    [Fact]
    public void H01_H03_CredentialsStayOutsideBundleAndCannotReplay()
    {
        var g=new SyntheticGate();
        var key=RandomNumberGenerator.GetBytes(32);
        var a=g.Rotate("controller",key);
        Assert.False(g.Accept(a,"controller",[]));
        Assert.False(g.Accept(a,"pool",key));
        Assert.True(g.Accept(a,"controller",key));
        var next=RandomNumberGenerator.GetBytes(32);
        var b=g.Rotate("controller",next);
        Assert.False(g.Accept(a,"controller",key));
        Assert.False(g.Accept(a,"controller",next));
        Assert.True(g.Accept(b,"controller",next));
        Assert.DoesNotContain(Convert.ToBase64String(key),Samples.Example().Export());
        foreach(var data in Bundle.Build(Samples.Load(),Mode.Compatible).Files().Values)
            Assert.DoesNotContain(Convert.ToBase64String(key),data);
    }

    [Fact]
    public void H02_L01_RealSyntheticCertificatesAndGroupMembership()
    {
        var now=new DateTimeOffset(2026,1,1,0,0,0,TimeSpan.Zero);
        using var caKey=ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var ca=new CertificateRequest("CN=Lab CA",caKey,HashAlgorithmName.SHA256);
        ca.CertificateExtensions.Add(new X509BasicConstraintsExtension(true,false,0,true));
        using var root=ca.CreateSelfSigned(now.AddDays(-20),now.AddDays(20));
        using var leafKey=ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var leaf=new CertificateRequest("CN=test.invalid",leafKey,HashAlgorithmName.SHA256);
        var san=new SubjectAlternativeNameBuilder();
        san.AddDnsName("test.invalid");
        leaf.CertificateExtensions.Add(san.Build());
        leaf.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection{new Oid("1.3.6.1.5.5.7.3.1")},true));
        using var cert=leaf.Create(root,now.AddDays(-1),now.AddDays(1),[1]);
        var good=OfflineTrust.Inspect("test.invalid",cert,root,now);
        var bad=OfflineTrust.Inspect("wrong.invalid",cert,root,now);
        var expired=OfflineTrust.Inspect("test.invalid",cert,root,now.AddDays(2)) with{Name="expired"};
        using var altKey=ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var other=new CertificateRequest("CN=Other",altKey,HashAlgorithmName.SHA256);
        using var altRoot=other.CreateSelfSigned(now.AddDays(-1),now.AddDays(1));
        var untrusted=OfflineTrust.Inspect("test.invalid",cert,altRoot,now) with{Name="untrusted"};
        var group=new Upstreams([bad,expired,untrusted,good with{Name="skip",SkipVerify=true},good]);
        Assert.True(good.Allowed);
        Assert.All(group.Members.Take(4),m=>Assert.False(m.Allowed));
        Assert.Equal(good.Name,group.FirstEligible);
        Assert.Same(group,group.Select("not-in-group","not-in-group"));
        Assert.Same(group,group.Select(bad.Name,bad.Name));
        Assert.Same(group,group.Select(good.Name,bad.Name));
        Assert.Equal(good.Name,group.Select(good.Name,good.Name).Selected);
        Assert.Null(new Upstreams([bad,expired]).FirstEligible);
    }

    [Fact]
    public async Task H05_M01_OnlyEnrolledPhoneGetsStaticBytes()
    {
        var responder=new PacResponder(Samples.Load(),Mode.Compatible);
        var rule=new Sharing(true,"sample","test","wired");
        var ok=new Device("sample","test","wired",true,true,true);
        Task<byte[]?> Phone(Device device) => responder.Request(Entry.Phone,false,rule,device,0,_=>Task.CompletedTask);
        foreach(var other in new[]{ok with{Network="new"},ok with{Adapter="other"},ok with{Private=false},ok with{Authorized=false},
            ok with{CanAuthenticate=false},ok with{Id="other"}}) Assert.Null(await Phone(other));
        Assert.Null(await responder.Request(Entry.Desktop,false,rule,null,0,_=>Task.CompletedTask));
        Assert.False((rule with{Enabled=false}).Allows(ok));
        var bytes=await Phone(ok);
        Assert.NotNull(bytes);
        var body=Encoding.UTF8.GetString(bytes);
        foreach(var token in new[]{"//","/*","203.0.113.","127.0.0.1:","9090","8896","token","secret","RELAY","Desktop"})
            Assert.DoesNotContain(token,body,StringComparison.OrdinalIgnoreCase);
        Assert.Equal(Pac.P,new JsPac(body,Entry.Phone).Evaluate("api.openai.com"));
        _=new Replay().Run();
        Assert.Equal(bytes,await Phone(ok));
    }
    [Fact]
    public async Task M14_SaturatedSlowReadersReleaseAndHealthSurvives()
    {
        var service=new PacResponder(Samples.Load(),Mode.Compatible);
        var deny=new Sharing(false,"","","");
        Task<byte[]?> Get(int bytes,Func<CancellationToken,Task> read) => service.Request(Entry.Desktop,true,deny,null,bytes,read);
        Assert.Null(await Get(8193,_=>Task.CompletedTask));
        var never=new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var pending=Enumerable.Range(0,4).Select(_=>Get(20,_=>never.Task)).ToArray();
        Assert.Null(await Get(0,_=>Task.CompletedTask));
        Assert.True(service.Ready);
        Assert.All(await Task.WhenAll(pending).WaitAsync(TimeSpan.FromSeconds(5)),Assert.Null);
        Assert.NotNull(await Get(0,_=>Task.CompletedTask));
    }
}
