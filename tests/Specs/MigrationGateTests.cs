using System.Reflection;
using DshProxy.Runtime;
using Xunit;

namespace DshProxy.Specs;

public sealed class MigrationGateTests
{
    // ============================================================
    // 1. C01 退役准备
    // ============================================================

    private static LowPrivilegeEntryEvidence Entry(
        LowPrivilegeEntryKind kind = LowPrivilegeEntryKind.ProxyAutoStart,
        EvidenceState state = EvidenceState.Passed) => new(kind, state);

    private static C01RetirementInput ReadyRetirementInput() => new(
        EvidenceState.Passed,
        EvidenceState.Passed,
        [Entry(), Entry(LowPrivilegeEntryKind.GuardSupervisor)],
        EvidenceState.Passed,
        EvidenceState.Passed,
        EvidenceState.Passed,
        EvidenceState.Passed);

    [Fact]
    public void Retirement_AllEvidencePassed_IsReadyWithNoBlockers()
    {
        var result = MigrationGate.EvaluateRetirementPreparation(ReadyRetirementInput());

        Assert.True(result.Ready);
        Assert.Empty(result.Blockers);
    }

    [Fact]
    public void Retirement_NullInput_IsBlockedWithUnknownForEveryItem()
    {
        var result = MigrationGate.EvaluateRetirementPreparation(null!);

        Assert.False(result.Ready);
        Assert.Equal(
            new[]
            {
                RetirementBlocker.IdentityUnknown,
                RetirementBlocker.AclFullChainUnknown,
                RetirementBlocker.LowPrivilegeEntriesIncomplete,
                RetirementBlocker.PauseUnknown,
                RetirementBlocker.DuplicatePreventionUnknown,
                RetirementBlocker.OfflineRollbackDrillUnknown,
                RetirementBlocker.CommunicationUnknown,
            },
            result.Blockers);
    }

    [Theory]
    [InlineData("Identity", EvidenceState.Unknown, RetirementBlocker.IdentityUnknown)]
    [InlineData("Identity", EvidenceState.Failed, RetirementBlocker.IdentityFailed)]
    [InlineData("Acl", EvidenceState.Unknown, RetirementBlocker.AclFullChainUnknown)]
    [InlineData("Acl", EvidenceState.Failed, RetirementBlocker.AclFullChainFailed)]
    [InlineData("Pause", EvidenceState.Unknown, RetirementBlocker.PauseUnknown)]
    [InlineData("Pause", EvidenceState.Failed, RetirementBlocker.PauseFailed)]
    [InlineData("Duplicate", EvidenceState.Unknown, RetirementBlocker.DuplicatePreventionUnknown)]
    [InlineData("Duplicate", EvidenceState.Failed, RetirementBlocker.DuplicatePreventionFailed)]
    [InlineData("Rollback", EvidenceState.Unknown, RetirementBlocker.OfflineRollbackDrillUnknown)]
    [InlineData("Rollback", EvidenceState.Failed, RetirementBlocker.OfflineRollbackDrillFailed)]
    [InlineData("Communication", EvidenceState.Unknown, RetirementBlocker.CommunicationUnknown)]
    [InlineData("Communication", EvidenceState.Failed, RetirementBlocker.CommunicationFailed)]
    public void Retirement_AnySingleEvidenceUnknownOrFailed_ReportsExactBlocker(
        string field, EvidenceState state, RetirementBlocker expected)
    {
        var input = ReadyRetirementInput();
        input = field switch
        {
            "Identity" => input with { IdentityVerified = state },
            "Acl" => input with { AclFullChainVerified = state },
            "Pause" => input with { PauseVerified = state },
            "Duplicate" => input with { DuplicatePreventionVerified = state },
            "Rollback" => input with { OfflineRollbackDrillVerified = state },
            "Communication" => input with { CommunicationVerified = state },
            _ => throw new ArgumentOutOfRangeException(nameof(field)),
        };

        var result = MigrationGate.EvaluateRetirementPreparation(input);

        Assert.False(result.Ready);
        Assert.Equal(new[] { expected }, result.Blockers);
    }

    [Fact]
    public void Retirement_AllEvidenceUnknown_ReportsEveryUnknownBlocker()
    {
        var input = new C01RetirementInput(
            EvidenceState.Unknown,
            EvidenceState.Unknown,
            [Entry(state: EvidenceState.Unknown), Entry(LowPrivilegeEntryKind.GuardSupervisor, EvidenceState.Unknown)],
            EvidenceState.Unknown,
            EvidenceState.Unknown,
            EvidenceState.Unknown,
            EvidenceState.Unknown);

        var result = MigrationGate.EvaluateRetirementPreparation(input);

        Assert.False(result.Ready);
        Assert.Equal(
            new[]
            {
                RetirementBlocker.IdentityUnknown,
                RetirementBlocker.AclFullChainUnknown,
                RetirementBlocker.LowPrivilegeEntriesUnknown,
                RetirementBlocker.PauseUnknown,
                RetirementBlocker.DuplicatePreventionUnknown,
                RetirementBlocker.OfflineRollbackDrillUnknown,
                RetirementBlocker.CommunicationUnknown,
            },
            result.Blockers);
    }

    [Fact]
    public void Retirement_AllEvidenceFailed_ReportsEveryFailedBlocker()
    {
        var input = new C01RetirementInput(
            EvidenceState.Failed,
            EvidenceState.Failed,
            [Entry(state: EvidenceState.Failed), Entry(LowPrivilegeEntryKind.GuardSupervisor, EvidenceState.Failed)],
            EvidenceState.Failed,
            EvidenceState.Failed,
            EvidenceState.Failed,
            EvidenceState.Failed);

        var result = MigrationGate.EvaluateRetirementPreparation(input);

        Assert.False(result.Ready);
        Assert.Equal(
            new[]
            {
                RetirementBlocker.IdentityFailed,
                RetirementBlocker.AclFullChainFailed,
                RetirementBlocker.LowPrivilegeEntriesFailed,
                RetirementBlocker.PauseFailed,
                RetirementBlocker.DuplicatePreventionFailed,
                RetirementBlocker.OfflineRollbackDrillFailed,
                RetirementBlocker.CommunicationFailed,
            },
            result.Blockers);
    }

    [Fact]
    public void Retirement_MixedUnknownAndFailed_ReportsBothKindsDistinctly()
    {
        var input = ReadyRetirementInput() with
        {
            IdentityVerified = EvidenceState.Unknown,
            CommunicationVerified = EvidenceState.Failed,
        };

        var result = MigrationGate.EvaluateRetirementPreparation(input);

        Assert.False(result.Ready);
        Assert.Equal(
            new[] { RetirementBlocker.IdentityUnknown, RetirementBlocker.CommunicationFailed },
            result.Blockers);
    }

    [Fact]
    public void Retirement_LowPrivilegeEntriesNull_IsIncomplete()
    {
        var result = MigrationGate.EvaluateRetirementPreparation(ReadyRetirementInput() with { LowPrivilegeEntries = null! });

        Assert.False(result.Ready);
        Assert.Equal(new[] { RetirementBlocker.LowPrivilegeEntriesIncomplete }, result.Blockers);
    }

    [Fact]
    public void Retirement_LowPrivilegeEntriesEmpty_IsIncomplete()
    {
        var result = MigrationGate.EvaluateRetirementPreparation(ReadyRetirementInput() with { LowPrivilegeEntries = [] });

        Assert.False(result.Ready);
        Assert.Equal(new[] { RetirementBlocker.LowPrivilegeEntriesIncomplete }, result.Blockers);
    }

    [Theory]
    [InlineData(LowPrivilegeEntryKind.ProxyAutoStart)]
    [InlineData(LowPrivilegeEntryKind.GuardSupervisor)]
    public void Retirement_OnlyOneLowPrivilegeEntry_IsIncomplete(LowPrivilegeEntryKind only)
    {
        var result = MigrationGate.EvaluateRetirementPreparation(ReadyRetirementInput() with
        {
            LowPrivilegeEntries = [Entry(only)],
        });

        Assert.False(result.Ready);
        Assert.Equal(new[] { RetirementBlocker.LowPrivilegeEntriesIncomplete }, result.Blockers);
    }

    [Fact]
    public void Retirement_DuplicateLowPrivilegeEntry_IsBlocked()
    {
        var result = MigrationGate.EvaluateRetirementPreparation(ReadyRetirementInput() with
        {
            LowPrivilegeEntries =
            [
                Entry(),
                Entry(),
                Entry(LowPrivilegeEntryKind.GuardSupervisor),
            ],
        });

        Assert.False(result.Ready);
        Assert.Equal(new[] { RetirementBlocker.LowPrivilegeEntriesDuplicate }, result.Blockers);
    }

    [Fact]
    public void Retirement_UnknownLowPrivilegeEntryKind_IsIncomplete()
    {
        var result = MigrationGate.EvaluateRetirementPreparation(ReadyRetirementInput() with
        {
            LowPrivilegeEntries =
            [
                Entry(LowPrivilegeEntryKind.Unknown),
                Entry(),
                Entry(LowPrivilegeEntryKind.GuardSupervisor),
            ],
        });

        Assert.False(result.Ready);
        Assert.Equal(new[] { RetirementBlocker.LowPrivilegeEntriesIncomplete }, result.Blockers);
    }

    [Fact]
    public void Retirement_InvalidEnumLowPrivilegeEntryKind_IsIncomplete()
    {
        var result = MigrationGate.EvaluateRetirementPreparation(ReadyRetirementInput() with
        {
            LowPrivilegeEntries =
            [
                Entry((LowPrivilegeEntryKind)99),
                Entry(),
                Entry(LowPrivilegeEntryKind.GuardSupervisor),
            ],
        });

        Assert.False(result.Ready);
        Assert.Equal(new[] { RetirementBlocker.LowPrivilegeEntriesIncomplete }, result.Blockers);
    }

    [Fact]
    public void Retirement_NullLowPrivilegeEntryItem_IsIncomplete()
    {
        var result = MigrationGate.EvaluateRetirementPreparation(ReadyRetirementInput() with
        {
            LowPrivilegeEntries = [null!, Entry(), Entry(LowPrivilegeEntryKind.GuardSupervisor)],
        });

        Assert.False(result.Ready);
        Assert.Equal(new[] { RetirementBlocker.LowPrivilegeEntriesIncomplete }, result.Blockers);
    }

    [Theory]
    [InlineData(EvidenceState.Unknown, RetirementBlocker.LowPrivilegeEntriesUnknown)]
    [InlineData(EvidenceState.Failed, RetirementBlocker.LowPrivilegeEntriesFailed)]
    public void Retirement_LowPrivilegeEntryNotPassed_ReportsUnknownOrFailed(
        EvidenceState state, RetirementBlocker expected)
    {
        var result = MigrationGate.EvaluateRetirementPreparation(ReadyRetirementInput() with
        {
            LowPrivilegeEntries =
            [
                Entry(LowPrivilegeEntryKind.ProxyAutoStart, state),
                Entry(LowPrivilegeEntryKind.GuardSupervisor),
            ],
        });

        Assert.False(result.Ready);
        Assert.Equal(new[] { expected }, result.Blockers);
    }

    [Fact]
    public void Retirement_ReversedLowPrivilegeEntryOrder_StillReady()
    {
        var result = MigrationGate.EvaluateRetirementPreparation(ReadyRetirementInput() with
        {
            LowPrivilegeEntries =
            [
                Entry(LowPrivilegeEntryKind.GuardSupervisor),
                Entry(LowPrivilegeEntryKind.ProxyAutoStart),
            ],
        });

        Assert.True(result.Ready);
        Assert.Empty(result.Blockers);
    }

    [Fact]
    public void Retirement_BlockerListIsReadOnly_AndResultCarriesNoAuthorizationText()
    {
        var result = MigrationGate.EvaluateRetirementPreparation(null!);

        var list = Assert.IsAssignableFrom<IList<RetirementBlocker>>(result.Blockers);
        Assert.True(list.IsReadOnly);
        Assert.Throws<NotSupportedException>(() => list.Add(RetirementBlocker.IdentityUnknown));
        AssertNoSecretLikeProperties(typeof(RetirementPreparationResult));
    }

    // ============================================================
    // 2. 上游候选证书
    // ============================================================

    private static CertificateEvidence Cert(
        EvidenceState name = EvidenceState.Passed,
        EvidenceState chain = EvidenceState.Passed,
        EvidenceState usage = EvidenceState.Passed,
        EvidenceState validity = EvidenceState.Passed,
        EvidenceState revocation = EvidenceState.Passed) => new(name, chain, usage, validity, revocation);

    private static UpstreamCandidate Candidate(string id, CertificateEvidence? cert = null) =>
        new(id, cert ?? Cert());

    private static UpstreamCandidatesInput ReadyCandidatesInput() => new(
        [
            Candidate("primary"),
            Candidate("backup"),
        ]);

    [Fact]
    public void Upstream_AllCandidatesVerified_AllEligibleAndNeverDirect()
    {
        var result = MigrationGate.EvaluateUpstreamCandidates(ReadyCandidatesInput());

        Assert.Equal(new[] { "primary", "backup" }, result.EligibleIds);
        Assert.All(result.Candidates, c =>
        {
            Assert.True(c.Eligible);
            Assert.Empty(c.Defects);
            Assert.Empty(c.Blockers);
        });
        Assert.False(result.Blocked);
        Assert.False(result.DirectAllowed);
    }

    [Fact]
    public void Upstream_NullInput_BlocksAndNeverAllowsDirect()
    {
        var result = MigrationGate.EvaluateUpstreamCandidates(null!);

        Assert.Empty(result.Candidates);
        Assert.Empty(result.EligibleIds);
        Assert.True(result.Blocked);
        Assert.False(result.DirectAllowed);
    }

    [Fact]
    public void Upstream_NullCandidateList_BlocksAndNeverAllowsDirect()
    {
        var result = MigrationGate.EvaluateUpstreamCandidates(new UpstreamCandidatesInput(null!));

        Assert.Empty(result.Candidates);
        Assert.Empty(result.EligibleIds);
        Assert.True(result.Blocked);
        Assert.False(result.DirectAllowed);
    }

    [Fact]
    public void Upstream_EmptyCandidateList_BlocksAndNeverAllowsDirect()
    {
        var result = MigrationGate.EvaluateUpstreamCandidates(new UpstreamCandidatesInput([]));

        Assert.Empty(result.Candidates);
        Assert.Empty(result.EligibleIds);
        Assert.True(result.Blocked);
        Assert.False(result.DirectAllowed);
    }

    [Theory]
    [InlineData(CertificateAspect.Name, EvidenceState.Unknown)]
    [InlineData(CertificateAspect.Name, EvidenceState.Failed)]
    [InlineData(CertificateAspect.Chain, EvidenceState.Unknown)]
    [InlineData(CertificateAspect.Chain, EvidenceState.Failed)]
    [InlineData(CertificateAspect.Usage, EvidenceState.Unknown)]
    [InlineData(CertificateAspect.Usage, EvidenceState.Failed)]
    [InlineData(CertificateAspect.Validity, EvidenceState.Unknown)]
    [InlineData(CertificateAspect.Validity, EvidenceState.Failed)]
    [InlineData(CertificateAspect.Revocation, EvidenceState.Unknown)]
    [InlineData(CertificateAspect.Revocation, EvidenceState.Failed)]
    public void Upstream_AnySingleCertificateAspectUnknownOrFailed_ExcludesCandidate(
        CertificateAspect aspect, EvidenceState state)
    {
        CertificateEvidence cert = aspect switch
        {
            CertificateAspect.Name => Cert(name: state),
            CertificateAspect.Chain => Cert(chain: state),
            CertificateAspect.Usage => Cert(usage: state),
            CertificateAspect.Validity => Cert(validity: state),
            CertificateAspect.Revocation => Cert(revocation: state),
            _ => throw new ArgumentOutOfRangeException(nameof(aspect)),
        };
        var result = MigrationGate.EvaluateUpstreamCandidates(new UpstreamCandidatesInput(
        [
            Candidate("primary", cert),
            Candidate("backup"),
        ]));

        Assert.Equal(new[] { "backup" }, result.EligibleIds);
        Assert.False(result.Blocked);
        Assert.False(result.DirectAllowed);
        var primary = result.Candidates[0];
        Assert.False(primary.Eligible);
        Assert.Equal("primary", primary.Id);
        Assert.Equal(new[] { new CertificateDefect(aspect, state) }, primary.Defects);
        Assert.Empty(primary.Blockers);
        Assert.True(result.Candidates[1].Eligible);
    }

    [Fact]
    public void Upstream_AllCandidatesFailed_BlocksAndNeverAllowsDirect()
    {
        var result = MigrationGate.EvaluateUpstreamCandidates(new UpstreamCandidatesInput(
        [
            Candidate("primary", Cert(validity: EvidenceState.Failed)),
            Candidate("backup", Cert(revocation: EvidenceState.Unknown)),
        ]));

        Assert.Empty(result.EligibleIds);
        Assert.True(result.Blocked);
        Assert.False(result.DirectAllowed);
        Assert.All(result.Candidates, c => Assert.False(c.Eligible));
        Assert.Equal(new[] { new CertificateDefect(CertificateAspect.Validity, EvidenceState.Failed) }, result.Candidates[0].Defects);
        Assert.Equal(new[] { new CertificateDefect(CertificateAspect.Revocation, EvidenceState.Unknown) }, result.Candidates[1].Defects);
    }

    [Fact]
    public void Upstream_OneCandidateFailsWhileOtherPasses_OnlyFailedExcluded()
    {
        var result = MigrationGate.EvaluateUpstreamCandidates(new UpstreamCandidatesInput(
        [
            Candidate("primary", Cert(name: EvidenceState.Failed, chain: EvidenceState.Failed)),
            Candidate("backup"),
            Candidate("third", Cert(usage: EvidenceState.Unknown)),
        ]));

        Assert.Equal(new[] { "backup" }, result.EligibleIds);
        Assert.False(result.Blocked);
        Assert.False(result.DirectAllowed);
        Assert.Equal(
            new[]
            {
                new CertificateDefect(CertificateAspect.Name, EvidenceState.Failed),
                new CertificateDefect(CertificateAspect.Chain, EvidenceState.Failed),
            },
            result.Candidates[0].Defects);
        Assert.Equal(
            new[] { new CertificateDefect(CertificateAspect.Usage, EvidenceState.Unknown) },
            result.Candidates[2].Defects);
    }

    [Fact]
    public void Upstream_AllFiveAspectsFailed_ReportsAllDefectsInFixedOrder()
    {
        var failed = Cert(
            name: EvidenceState.Failed,
            chain: EvidenceState.Failed,
            usage: EvidenceState.Failed,
            validity: EvidenceState.Failed,
            revocation: EvidenceState.Failed);

        var result = MigrationGate.EvaluateUpstreamCandidates(new UpstreamCandidatesInput([Candidate("primary", failed)]));

        Assert.True(result.Blocked);
        Assert.False(result.DirectAllowed);
        Assert.Equal(
            new[]
            {
                new CertificateDefect(CertificateAspect.Name, EvidenceState.Failed),
                new CertificateDefect(CertificateAspect.Chain, EvidenceState.Failed),
                new CertificateDefect(CertificateAspect.Usage, EvidenceState.Failed),
                new CertificateDefect(CertificateAspect.Validity, EvidenceState.Failed),
                new CertificateDefect(CertificateAspect.Revocation, EvidenceState.Failed),
            },
            result.Candidates[0].Defects);
    }

    [Fact]
    public void Upstream_NullCandidateItem_IsExcludedWithUnknownDefectsAndMissingId()
    {
        var result = MigrationGate.EvaluateUpstreamCandidates(new UpstreamCandidatesInput(
        [
            null!,
            Candidate("backup"),
        ]));

        Assert.Equal(new[] { "backup" }, result.EligibleIds);
        Assert.False(result.Blocked);
        Assert.False(result.DirectAllowed);
        var bad = result.Candidates[0];
        Assert.False(bad.Eligible);
        Assert.Equal(string.Empty, bad.Id);
        Assert.Equal(Enum.GetValues<CertificateAspect>(), bad.Defects.Select(d => d.Aspect));
        Assert.All(bad.Defects, d => Assert.Equal(EvidenceState.Unknown, d.State));
        Assert.Equal(new[] { UpstreamCandidateBlocker.MissingId }, bad.Blockers);
    }

    [Fact]
    public void Upstream_NullCertificate_IsExcludedWithAllAspectsUnknown()
    {
        var result = MigrationGate.EvaluateUpstreamCandidates(new UpstreamCandidatesInput(
        [
            new UpstreamCandidate("primary", null!),
        ]));

        Assert.Empty(result.EligibleIds);
        Assert.True(result.Blocked);
        Assert.False(result.DirectAllowed);
        var bad = result.Candidates[0];
        Assert.False(bad.Eligible);
        Assert.Equal(Enum.GetValues<CertificateAspect>(), bad.Defects.Select(d => d.Aspect));
        Assert.All(bad.Defects, d => Assert.Equal(EvidenceState.Unknown, d.State));
    }

    [Fact]
    public void Upstream_MissingCandidateId_IsExcludedEvenIfCertificatePasses()
    {
        foreach (var id in new string?[] { null, "", "   " })
        {
            var result = MigrationGate.EvaluateUpstreamCandidates(new UpstreamCandidatesInput(
            [
                Candidate(id!, Cert()),
                Candidate("backup"),
            ]));

            Assert.Equal(new[] { "backup" }, result.EligibleIds);
            Assert.False(result.Blocked);
            Assert.False(result.DirectAllowed);
            var bad = result.Candidates[0];
            Assert.False(bad.Eligible);
            Assert.Empty(bad.Defects);
            Assert.Equal(new[] { UpstreamCandidateBlocker.MissingId }, bad.Blockers);
        }
    }

    [Fact]
    public void Upstream_DuplicateCandidateId_ExcludesAllOccurrences()
    {
        var result = MigrationGate.EvaluateUpstreamCandidates(new UpstreamCandidatesInput(
        [
            Candidate("primary"),
            Candidate("backup"),
            Candidate("primary"),
        ]));

        Assert.Equal(new[] { "backup" }, result.EligibleIds);
        Assert.False(result.Blocked);
        Assert.False(result.DirectAllowed);
        Assert.False(result.Candidates[0].Eligible);
        Assert.True(result.Candidates[1].Eligible);
        Assert.False(result.Candidates[2].Eligible);
        Assert.Equal(new[] { UpstreamCandidateBlocker.DuplicateId }, result.Candidates[0].Blockers);
        Assert.Equal(new[] { UpstreamCandidateBlocker.DuplicateId }, result.Candidates[2].Blockers);
    }

    [Fact]
    public void Upstream_CandidateResultListIsReadOnly_AndCarriesNoDirectAllowance()
    {
        var result = MigrationGate.EvaluateUpstreamCandidates(ReadyCandidatesInput());

        var list = Assert.IsAssignableFrom<IList<UpstreamCandidateVerdict>>(result.Candidates);
        Assert.True(list.IsReadOnly);
        Assert.Throws<NotSupportedException>(() => list.Clear());
        Assert.False(result.DirectAllowed);
        AssertNoSecretLikeProperties(typeof(UpstreamCandidatesResult));
        AssertNoSecretLikeProperties(typeof(UpstreamCandidateVerdict));
    }

    // ============================================================
    // 3. 管理认证切换准备
    // ============================================================

    private const long CurrentGeneration = 3;

    private static ManagementCaller Caller(
        ManagementCallerKind kind,
        string? identity = null,
        ManagementEntry entry = ManagementEntry.LoopbackManagement,
        long generation = CurrentGeneration) =>
        new(kind, identity ?? "caller-" + kind.ToString().ToLowerInvariant(), entry, generation);

    private static ManagementCaller[] AllCallers() =>
    [
        Caller(ManagementCallerKind.Reload),
        Caller(ManagementCallerKind.SwitchGroup),
        Caller(ManagementCallerKind.Guard),
        Caller(ManagementCallerKind.Recovery),
        Caller(ManagementCallerKind.Diagnostics),
    ];

    private static ManagementRollbackPlan GoodRollback() => new(
        EvidenceState.Passed,
        EvidenceState.Passed);

    private static ManagementAuthSwitchInput ReadyAuthInput() => new(
        AllCallers(),
        CurrentGeneration,
        ManagementEntry.LoopbackManagement,
        GoodRollback());

    [Fact]
    public void Management_AllFiveCallersReady_IsReadyWithNoBlockers()
    {
        var result = MigrationGate.EvaluateManagementAuthSwitch(ReadyAuthInput());

        Assert.True(result.Ready);
        Assert.Empty(result.Blockers);
    }

    [Fact]
    public void Management_CallersInAnyOrder_StillReady()
    {
        var input = ReadyAuthInput() with
        {
            Callers = AllCallers().Reverse().ToArray(),
        };

        var result = MigrationGate.EvaluateManagementAuthSwitch(input);

        Assert.True(result.Ready);
        Assert.Empty(result.Blockers);
    }

    [Fact]
    public void Management_NullInput_IsBlockedWithAllCategories()
    {
        var result = MigrationGate.EvaluateManagementAuthSwitch(null!);

        Assert.False(result.Ready);
        Assert.Equal(
            new[]
            {
                ManagementAuthBlocker.ManagementBindingUnknown,
                ManagementAuthBlocker.CredentialGenerationUnknown,
                ManagementAuthBlocker.MissingReloadCaller,
                ManagementAuthBlocker.MissingSwitchGroupCaller,
                ManagementAuthBlocker.MissingGuardCaller,
                ManagementAuthBlocker.MissingRecoveryCaller,
                ManagementAuthBlocker.MissingDiagnosticsCaller,
                ManagementAuthBlocker.RollbackRevokedCredentialUnverified,
                ManagementAuthBlocker.RollbackExpiredDynamicRuleUnverified,
            },
            result.Blockers);
    }

    [Theory]
    [InlineData(ManagementEntry.Unknown, ManagementAuthBlocker.ManagementBindingUnknown)]
    [InlineData(ManagementEntry.NonLoopbackManagement, ManagementAuthBlocker.ManagementBindingNotLoopback)]
    [InlineData(ManagementEntry.LegacyBypass, ManagementAuthBlocker.ManagementBindingNotLoopback)]
    [InlineData((ManagementEntry)99, ManagementAuthBlocker.ManagementBindingUnknown)]
    public void Management_BindingNotLoopback_IsBlocked(ManagementEntry binding, ManagementAuthBlocker expected)
    {
        var result = MigrationGate.EvaluateManagementAuthSwitch(ReadyAuthInput() with { Binding = binding });

        Assert.False(result.Ready);
        Assert.Equal(new[] { expected }, result.Blockers);
    }

    [Theory]
    [InlineData(0L, ManagementAuthBlocker.CredentialGenerationInvalid)]
    [InlineData(-1L, ManagementAuthBlocker.CredentialGenerationInvalid)]
    [InlineData(long.MinValue, ManagementAuthBlocker.CredentialGenerationInvalid)]
    public void Management_CurrentCredentialGenerationInvalid_IsBlocked(long generation, ManagementAuthBlocker expected)
    {
        var input = ReadyAuthInput() with
        {
            CurrentCredentialGeneration = generation,
            Callers = AllCallers().Select(c => c with { CredentialGeneration = generation }).ToArray(),
        };

        var result = MigrationGate.EvaluateManagementAuthSwitch(input);

        Assert.False(result.Ready);
        Assert.Contains(expected, result.Blockers);
        Assert.Contains(ManagementAuthBlocker.StaleCredentialGeneration, result.Blockers);
    }

    [Fact]
    public void Management_NullCallers_ReportsAllFiveMissing()
    {
        var result = MigrationGate.EvaluateManagementAuthSwitch(ReadyAuthInput() with { Callers = null! });

        Assert.False(result.Ready);
        Assert.Equal(
            new[]
            {
                ManagementAuthBlocker.MissingReloadCaller,
                ManagementAuthBlocker.MissingSwitchGroupCaller,
                ManagementAuthBlocker.MissingGuardCaller,
                ManagementAuthBlocker.MissingRecoveryCaller,
                ManagementAuthBlocker.MissingDiagnosticsCaller,
            },
            result.Blockers);
    }

    [Fact]
    public void Management_EmptyCallers_ReportsAllFiveMissing()
    {
        var result = MigrationGate.EvaluateManagementAuthSwitch(ReadyAuthInput() with { Callers = [] });

        Assert.False(result.Ready);
        Assert.Equal(
            new[]
            {
                ManagementAuthBlocker.MissingReloadCaller,
                ManagementAuthBlocker.MissingSwitchGroupCaller,
                ManagementAuthBlocker.MissingGuardCaller,
                ManagementAuthBlocker.MissingRecoveryCaller,
                ManagementAuthBlocker.MissingDiagnosticsCaller,
            },
            result.Blockers);
    }

    [Theory]
    [InlineData(ManagementCallerKind.Reload, ManagementAuthBlocker.MissingReloadCaller)]
    [InlineData(ManagementCallerKind.SwitchGroup, ManagementAuthBlocker.MissingSwitchGroupCaller)]
    [InlineData(ManagementCallerKind.Guard, ManagementAuthBlocker.MissingGuardCaller)]
    [InlineData(ManagementCallerKind.Recovery, ManagementAuthBlocker.MissingRecoveryCaller)]
    [InlineData(ManagementCallerKind.Diagnostics, ManagementAuthBlocker.MissingDiagnosticsCaller)]
    public void Management_AnySingleCallerKindMissing_ReportsExactBlocker(
        ManagementCallerKind missing, ManagementAuthBlocker expected)
    {
        var input = ReadyAuthInput() with
        {
            Callers = AllCallers().Where(c => c.Kind != missing).ToArray(),
        };

        var result = MigrationGate.EvaluateManagementAuthSwitch(input);

        Assert.False(result.Ready);
        Assert.Equal(new[] { expected }, result.Blockers);
    }

    [Fact]
    public void Management_DuplicateCallerKind_IsBlocked()
    {
        var input = ReadyAuthInput() with
        {
            Callers = AllCallers().Append(Caller(ManagementCallerKind.Reload, "caller-reload-2")).ToArray(),
        };

        var result = MigrationGate.EvaluateManagementAuthSwitch(input);

        Assert.False(result.Ready);
        Assert.Equal(new[] { ManagementAuthBlocker.DuplicateCallerClass }, result.Blockers);
    }

    [Fact]
    public void Management_DuplicateCallerIdentityAcrossKinds_IsBlocked()
    {
        var callers = AllCallers();
        callers[1] = callers[1] with { Identity = callers[0].Identity };

        var result = MigrationGate.EvaluateManagementAuthSwitch(ReadyAuthInput() with { Callers = callers });

        Assert.False(result.Ready);
        Assert.Equal(new[] { ManagementAuthBlocker.DuplicateCallerIdentity }, result.Blockers);
    }

    [Fact]
    public void Management_DuplicateCallerIdentityWithWhitespace_IsBlocked()
    {
        var callers = AllCallers();
        callers[1] = callers[1] with { Identity = " " + callers[0].Identity + " " };

        var result = MigrationGate.EvaluateManagementAuthSwitch(ReadyAuthInput() with { Callers = callers });

        Assert.False(result.Ready);
        Assert.Equal(new[] { ManagementAuthBlocker.DuplicateCallerIdentity }, result.Blockers);
    }

    [Fact]
    public void Management_MissingCallerIdentity_IsBlocked()
    {
        foreach (var identity in new string?[] { null, "", "   " })
        {
            var callers = AllCallers();
            callers[2] = callers[2] with { Identity = identity };

            var result = MigrationGate.EvaluateManagementAuthSwitch(ReadyAuthInput() with { Callers = callers });

            Assert.False(result.Ready);
            Assert.Equal(new[] { ManagementAuthBlocker.MissingCallerIdentity }, result.Blockers);
        }
    }

    [Fact]
    public void Management_NullCallerItem_ReportsUnknownClassAndMissingIdentity()
    {
        var input = ReadyAuthInput() with
        {
            Callers = AllCallers().Append<ManagementCaller>(null!).ToArray(),
        };

        var result = MigrationGate.EvaluateManagementAuthSwitch(input);

        Assert.False(result.Ready);
        Assert.Equal(
            new[] { ManagementAuthBlocker.UnknownCallerClass, ManagementAuthBlocker.MissingCallerIdentity },
            result.Blockers);
    }

    [Fact]
    public void Management_UnknownCallerKindEnum_IsBlocked()
    {
        var input = ReadyAuthInput() with
        {
            Callers = AllCallers().Append(
                new ManagementCaller((ManagementCallerKind)99, "caller-other", ManagementEntry.LoopbackManagement, CurrentGeneration)).ToArray(),
        };

        var result = MigrationGate.EvaluateManagementAuthSwitch(input);

        Assert.False(result.Ready);
        Assert.Equal(new[] { ManagementAuthBlocker.UnknownCallerClass }, result.Blockers);
    }

    [Theory]
    [InlineData(ManagementEntry.Unknown)]
    [InlineData(ManagementEntry.NonLoopbackManagement)]
    [InlineData(ManagementEntry.LegacyBypass)]
    [InlineData((ManagementEntry)99)]
    public void Management_CallerEntryMisuse_IsBlocked(ManagementEntry entry)
    {
        var callers = AllCallers();
        callers[4] = callers[4] with { Entry = entry };

        var result = MigrationGate.EvaluateManagementAuthSwitch(ReadyAuthInput() with { Callers = callers });

        Assert.False(result.Ready);
        Assert.Equal(new[] { ManagementAuthBlocker.CallerEntryMisuse }, result.Blockers);
    }

    [Theory]
    [InlineData(0L)]
    [InlineData(-1L)]
    [InlineData(2L)]
    [InlineData(4L)]
    public void Management_CallerCredentialGenerationNotCurrent_IsBlocked(long generation)
    {
        var callers = AllCallers();
        callers[3] = callers[3] with { CredentialGeneration = generation };

        var result = MigrationGate.EvaluateManagementAuthSwitch(ReadyAuthInput() with { Callers = callers });

        Assert.False(result.Ready);
        Assert.Equal(new[] { ManagementAuthBlocker.StaleCredentialGeneration }, result.Blockers);
    }

    [Fact]
    public void Management_RollbackNull_IsBlockedAsUnverified()
    {
        var result = MigrationGate.EvaluateManagementAuthSwitch(ReadyAuthInput() with { Rollback = null! });

        Assert.False(result.Ready);
        Assert.Equal(
            new[]
            {
                ManagementAuthBlocker.RollbackRevokedCredentialUnverified,
                ManagementAuthBlocker.RollbackExpiredDynamicRuleUnverified,
            },
            result.Blockers);
    }

    [Theory]
    [InlineData(EvidenceState.Unknown, ManagementAuthBlocker.RollbackRevokedCredentialUnverified)]
    [InlineData(EvidenceState.Failed, ManagementAuthBlocker.RollbackWouldReviveRevokedCredential)]
    public void Management_RollbackRevokedCredentialNotProvenSafe_IsBlocked(
        EvidenceState state, ManagementAuthBlocker expected)
    {
        var result = MigrationGate.EvaluateManagementAuthSwitch(ReadyAuthInput() with
        {
            Rollback = new ManagementRollbackPlan(state, EvidenceState.Passed),
        });

        Assert.False(result.Ready);
        Assert.Equal(new[] { expected }, result.Blockers);
    }

    [Theory]
    [InlineData(EvidenceState.Unknown, ManagementAuthBlocker.RollbackExpiredDynamicRuleUnverified)]
    [InlineData(EvidenceState.Failed, ManagementAuthBlocker.RollbackWouldReviveExpiredDynamicRule)]
    public void Management_RollbackExpiredDynamicRuleNotProvenSafe_IsBlocked(
        EvidenceState state, ManagementAuthBlocker expected)
    {
        var result = MigrationGate.EvaluateManagementAuthSwitch(ReadyAuthInput() with
        {
            Rollback = new ManagementRollbackPlan(EvidenceState.Passed, state),
        });

        Assert.False(result.Ready);
        Assert.Equal(new[] { expected }, result.Blockers);
    }

    [Fact]
    public void Management_BothRollbackGuardsFailed_ReportsBoth()
    {
        var result = MigrationGate.EvaluateManagementAuthSwitch(ReadyAuthInput() with
        {
            Rollback = new ManagementRollbackPlan(EvidenceState.Failed, EvidenceState.Failed),
        });

        Assert.False(result.Ready);
        Assert.Equal(
            new[]
            {
                ManagementAuthBlocker.RollbackWouldReviveRevokedCredential,
                ManagementAuthBlocker.RollbackWouldReviveExpiredDynamicRule,
            },
            result.Blockers);
    }

    [Fact]
    public void Management_ManyFailuresAtOnce_ReportsDistinctBlockersInStableOrder()
    {
        var callers = AllCallers();
        callers[0] = callers[0] with { Identity = "", Entry = ManagementEntry.NonLoopbackManagement, CredentialGeneration = 1 };
        var result = MigrationGate.EvaluateManagementAuthSwitch(ReadyAuthInput() with
        {
            Binding = ManagementEntry.NonLoopbackManagement,
            Callers = callers.Take(3).ToArray(),
            Rollback = new ManagementRollbackPlan(EvidenceState.Unknown, EvidenceState.Failed),
        });

        Assert.False(result.Ready);
        Assert.Equal(
            new[]
            {
                ManagementAuthBlocker.ManagementBindingNotLoopback,
                ManagementAuthBlocker.MissingCallerIdentity,
                ManagementAuthBlocker.CallerEntryMisuse,
                ManagementAuthBlocker.StaleCredentialGeneration,
                ManagementAuthBlocker.MissingRecoveryCaller,
                ManagementAuthBlocker.MissingDiagnosticsCaller,
                ManagementAuthBlocker.RollbackRevokedCredentialUnverified,
                ManagementAuthBlocker.RollbackWouldReviveExpiredDynamicRule,
            },
            result.Blockers);
        Assert.Equal(result.Blockers, result.Blockers.Distinct());
    }

    [Fact]
    public void Management_BlockerListIsReadOnly_AndResultCarriesNoCredentialText()
    {
        var result = MigrationGate.EvaluateManagementAuthSwitch(null!);

        var list = Assert.IsAssignableFrom<IList<ManagementAuthBlocker>>(result.Blockers);
        Assert.True(list.IsReadOnly);
        Assert.Throws<NotSupportedException>(() => list.Add(ManagementAuthBlocker.CredentialGenerationInvalid));
        AssertNoSecretLikeProperties(typeof(ManagementAuthSwitchResult));
    }

    // ============================================================
    // 4. 纯函数与边界自查
    // ============================================================

    [Fact]
    public void Gate_IsPureAndDeterministic_RepeatedCallsReturnEquivalentResults()
    {
        var upstream = ReadyCandidatesInput();
        var management = ReadyAuthInput();

        var r1 = MigrationGate.EvaluateRetirementPreparation(ReadyRetirementInput());
        var r2 = MigrationGate.EvaluateRetirementPreparation(ReadyRetirementInput());
        var u1 = MigrationGate.EvaluateUpstreamCandidates(upstream);
        var u2 = MigrationGate.EvaluateUpstreamCandidates(upstream);
        var m1 = MigrationGate.EvaluateManagementAuthSwitch(management);
        var m2 = MigrationGate.EvaluateManagementAuthSwitch(management);

        Assert.True(r1.Ready);
        Assert.Equal(r1.Ready, r2.Ready);
        Assert.Equal(r1.Blockers, r2.Blockers);
        Assert.Equal(u1.EligibleIds, u2.EligibleIds);
        Assert.Equal(u1.Blocked, u2.Blocked);
        Assert.Equal(u1.DirectAllowed, u2.DirectAllowed);
        Assert.Equal(u1.Candidates.Select(c => c.Id), u2.Candidates.Select(c => c.Id));
        Assert.Equal(m1.Ready, m2.Ready);
        Assert.Equal(m1.Blockers, m2.Blockers);
    }

    [Fact]
    public void Gate_IsStaticPureModel_WithOnlyThreePublicEvaluateMethods()
    {
        var type = typeof(MigrationGate);
        Assert.True(type.IsAbstract && type.IsSealed); // static class
        var methods = type.GetMethods(BindingFlags.Public | BindingFlags.Static | BindingFlags.DeclaredOnly);
        Assert.Equal(
            new[]
            {
                "EvaluateManagementAuthSwitch",
                "EvaluateRetirementPreparation",
                "EvaluateUpstreamCandidates",
            },
            methods.Select(m => m.Name).OrderBy(n => n, StringComparer.Ordinal));
        Assert.DoesNotContain(type.GetFields(BindingFlags.Public | BindingFlags.Static), f => !f.IsLiteral);
    }

    private static void AssertNoSecretLikeProperties(Type type)
    {
        foreach (var property in type.GetProperties(BindingFlags.Public | BindingFlags.Instance))
        {
            Assert.DoesNotContain("token", property.Name, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("secret", property.Name, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("password", property.Name, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("authorization", property.Name, StringComparison.OrdinalIgnoreCase);
        }
    }
}
