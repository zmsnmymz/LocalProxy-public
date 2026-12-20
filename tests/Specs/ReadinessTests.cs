using DshProxy.Core;
using DshProxy.Runtime;
using Xunit;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace DshProxy.Specs;
public sealed class ReadinessTests
{
    sealed class Clock:IClock{public long Seconds{get;set;}}
    const string Link="203.0.113.10:5600";
    static Lease Produce(long t,string node="a"){
        var producer=new Sessions(new Clock{Seconds=t});
        return producer.Observe(new(t,UuState.Active,"WT",node,1,true,true,[Link]));
    }
    [Fact] public void ReceiverExpiresWithoutAnyProducerCallback(){
        var time=new Clock{Seconds=2};var client=new LeaseReceiver(time);var lease=Produce(1);
        Assert.True(client.Offer(lease));Assert.False(client.Offer(lease));
        time.Seconds=5;
        Assert.True(client.WouldMatch(lease.Identity,"WT",Entry.Explicit,Link));
        Assert.False(client.WouldMatch(lease.Identity,"WT",Entry.Phone,Link));
        time.Seconds=6;
        Assert.False(client.WouldMatch(lease.Identity,"WT",Entry.Explicit,Link));
        Assert.False(client.Offer(lease));
        time.Seconds=3;
        Assert.False(client.Offer(lease));
        Assert.False(client.WouldMatch(lease.Identity,"WT",Entry.Explicit,Link));
    }
    [Fact] public void SwitchAndRevokeRejectOldSessionWithoutReplayingOnRestore(){
        var time=new Clock{Seconds=1};var r=new LeaseReceiver(time);var a=Produce(1);
        Assert.True(r.Offer(a));time.Seconds=2;var b=Produce(2,"b");Assert.True(r.Offer(b));
        Assert.False(r.WouldMatch(a.Identity,"WT",Entry.Explicit,Link));
        Assert.False(r.Offer(a));
        Assert.True(r.WouldMatch(b.Identity,"WT",Entry.Explicit,Link));
        r.Revoke();Assert.False(r.WouldMatch(b.Identity,"WT",Entry.Explicit,Link));
        Assert.False(r.Offer(b));
        Assert.False(new LeaseReceiver(time).WouldMatch(b.Identity,"WT",Entry.Explicit,Link));
        Assert.All(Bundle.Build(Samples.Load(),Mode.Strict).Files().Values,s=>Assert.DoesNotContain(Link,s));
    }
    [Fact] public void ActualOfflineChainRejectsClientOnlyEkuAndMissingRevocationEvidence(){
        var now=new DateTimeOffset(2026,1,1,0,0,0,TimeSpan.Zero);
        using var signer=ECDsa.Create();using var key=ECDsa.Create();
        var ca=new CertificateRequest("CN=Lab",signer,HashAlgorithmName.SHA256);
        ca.CertificateExtensions.Add(new X509BasicConstraintsExtension(true,false,0,true));
        using var root=ca.CreateSelfSigned(now.AddDays(-2),now.AddDays(2));
        var req=new CertificateRequest("CN=node.invalid",key,HashAlgorithmName.SHA256);
        var names=new SubjectAlternativeNameBuilder();names.AddDnsName("node.invalid");req.CertificateExtensions.Add(names.Build());
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection{new Oid("1.3.6.1.5.5.7.3.2")},true));
        using var cert=req.Create(root,now.AddDays(-1),now.AddDays(1),[5]);
        var result=OfflineTrust.Inspect("node.invalid",cert,root,now);
        Assert.False(result.Allowed);
        const EvidenceState good=EvidenceState.Passed;
        var verdict=MigrationGate.EvaluateUpstreamCandidates(new([new("a",new(good,good,good,good,EvidenceState.Unknown)),
            new("b",new(good,good,result.Allowed?good:EvidenceState.Failed,good,good))]));
        Assert.True(verdict.Blocked);Assert.False(verdict.DirectAllowed);
    }
    [Fact] public void C01_NoAutomaticRetirementWithMissingPhysicalRecovery(){
        const EvidenceState yes=EvidenceState.Passed;
        var state=MigrationGate.EvaluateRetirementPreparation(new(yes,EvidenceState.Failed,
            [new(LowPrivilegeEntryKind.GuardSupervisor,EvidenceState.Unknown),new(LowPrivilegeEntryKind.ProxyAutoStart,EvidenceState.Unknown)],
            yes,yes,EvidenceState.Unknown,yes));
        Assert.False(state.Ready);
        Assert.Contains(RetirementBlocker.LowPrivilegeEntriesUnknown,state.Blockers);
        Assert.Contains(RetirementBlocker.AclFullChainFailed,state.Blockers);
        Assert.Contains(RetirementBlocker.OfflineRollbackDrillUnknown,state.Blockers);
    }
}
