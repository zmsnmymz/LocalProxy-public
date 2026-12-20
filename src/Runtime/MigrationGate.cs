namespace DshProxy.Runtime;

/// <summary>纯证据状态：未知与失败都不视为通过。</summary>
public enum EvidenceState
{
    Unknown,
    Passed,
    Failed,
}

// ---------- 1. C01 退役准备 ----------

public enum LowPrivilegeEntryKind
{
    Unknown,
    ProxyAutoStart,
    GuardSupervisor,
}

public enum RetirementBlocker
{
    IdentityUnknown,
    IdentityFailed,
    AclFullChainUnknown,
    AclFullChainFailed,
    LowPrivilegeEntriesIncomplete,
    LowPrivilegeEntriesDuplicate,
    LowPrivilegeEntriesUnknown,
    LowPrivilegeEntriesFailed,
    PauseUnknown,
    PauseFailed,
    DuplicatePreventionUnknown,
    DuplicatePreventionFailed,
    OfflineRollbackDrillUnknown,
    OfflineRollbackDrillFailed,
    CommunicationUnknown,
    CommunicationFailed,
}

public sealed record LowPrivilegeEntryEvidence(LowPrivilegeEntryKind Kind, EvidenceState State);

public sealed record C01RetirementInput(
    EvidenceState IdentityVerified,
    EvidenceState AclFullChainVerified,
    IReadOnlyList<LowPrivilegeEntryEvidence> LowPrivilegeEntries,
    EvidenceState PauseVerified,
    EvidenceState DuplicatePreventionVerified,
    EvidenceState OfflineRollbackDrillVerified,
    EvidenceState CommunicationVerified);

/// <summary>只表达准备情况与阻断原因，不携带任何授权、凭据或令牌。</summary>
public sealed record RetirementPreparationResult(bool Ready, IReadOnlyList<RetirementBlocker> Blockers);

// ---------- 2. 上游候选证书 ----------

public enum CertificateAspect
{
    Name,
    Chain,
    Usage,
    Validity,
    Revocation,
}

public enum UpstreamCandidateBlocker
{
    MissingId,
    DuplicateId,
}

public sealed record CertificateEvidence(
    EvidenceState Name,
    EvidenceState Chain,
    EvidenceState Usage,
    EvidenceState Validity,
    EvidenceState Revocation);

public sealed record UpstreamCandidate(string Id, CertificateEvidence Certificate);

public sealed record UpstreamCandidatesInput(IReadOnlyList<UpstreamCandidate> Candidates);

public sealed record CertificateDefect(CertificateAspect Aspect, EvidenceState State);

public sealed record UpstreamCandidateVerdict(
    string Id,
    bool Eligible,
    IReadOnlyList<CertificateDefect> Defects,
    IReadOnlyList<UpstreamCandidateBlocker> Blockers);

/// <summary>DirectAllowed 恒为 false：候选全部失败时也只返回阻断，不直连。</summary>
public sealed record UpstreamCandidatesResult(
    IReadOnlyList<UpstreamCandidateVerdict> Candidates,
    IReadOnlyList<string> EligibleIds,
    bool Blocked,
    bool DirectAllowed);

// ---------- 3. 管理认证切换准备 ----------

public enum ManagementCallerKind
{
    Reload,
    SwitchGroup,
    Guard,
    Recovery,
    Diagnostics,
}

public enum ManagementEntry
{
    Unknown,
    LoopbackManagement,
    NonLoopbackManagement,
    LegacyBypass,
}

public sealed record ManagementCaller(
    ManagementCallerKind Kind,
    string? Identity,
    ManagementEntry Entry,
    long CredentialGeneration);

public sealed record ManagementRollbackPlan(
    EvidenceState RevokedCredentialNotRestored,
    EvidenceState ExpiredDynamicRuleNotRestored);

public sealed record ManagementAuthSwitchInput(
    IReadOnlyList<ManagementCaller> Callers,
    long CurrentCredentialGeneration,
    ManagementEntry Binding,
    ManagementRollbackPlan Rollback);

public enum ManagementAuthBlocker
{
    MissingReloadCaller,
    MissingSwitchGroupCaller,
    MissingGuardCaller,
    MissingRecoveryCaller,
    MissingDiagnosticsCaller,
    UnknownCallerClass,
    DuplicateCallerClass,
    DuplicateCallerIdentity,
    MissingCallerIdentity,
    CallerEntryMisuse,
    StaleCredentialGeneration,
    CredentialGenerationUnknown,
    CredentialGenerationInvalid,
    ManagementBindingNotLoopback,
    ManagementBindingUnknown,
    RollbackRevokedCredentialUnverified,
    RollbackWouldReviveRevokedCredential,
    RollbackExpiredDynamicRuleUnverified,
    RollbackWouldReviveExpiredDynamicRule,
}

public sealed record ManagementAuthSwitchResult(bool Ready, IReadOnlyList<ManagementAuthBlocker> Blockers);

/// <summary>
/// 迁移闸门的纯判断模型。所有输入均为合成证据枚举或匿名标识，不访问系统、网络、进程或凭据。
/// </summary>
public static class MigrationGate
{
    private static readonly LowPrivilegeEntryKind[] RequiredLowPrivilegeEntries =
    {
        LowPrivilegeEntryKind.ProxyAutoStart,
        LowPrivilegeEntryKind.GuardSupervisor,
    };

    private static readonly CertificateAspect[] CertificateAspects =
    {
        CertificateAspect.Name,
        CertificateAspect.Chain,
        CertificateAspect.Usage,
        CertificateAspect.Validity,
        CertificateAspect.Revocation,
    };

    private static readonly ManagementCallerKind[] RequiredCallerKinds =
    {
        ManagementCallerKind.Reload,
        ManagementCallerKind.SwitchGroup,
        ManagementCallerKind.Guard,
        ManagementCallerKind.Recovery,
        ManagementCallerKind.Diagnostics,
    };

    public static RetirementPreparationResult EvaluateRetirementPreparation(C01RetirementInput input)
    {
        var blockers = new List<RetirementBlocker>();
        if (input is null)
        {
            AddOnce(blockers, RetirementBlocker.IdentityUnknown);
            AddOnce(blockers, RetirementBlocker.AclFullChainUnknown);
            AddOnce(blockers, RetirementBlocker.LowPrivilegeEntriesIncomplete);
            AddOnce(blockers, RetirementBlocker.PauseUnknown);
            AddOnce(blockers, RetirementBlocker.DuplicatePreventionUnknown);
            AddOnce(blockers, RetirementBlocker.OfflineRollbackDrillUnknown);
            AddOnce(blockers, RetirementBlocker.CommunicationUnknown);
            return new RetirementPreparationResult(false, Array.AsReadOnly(blockers.ToArray()));
        }

        AddStateBlocker(blockers, input.IdentityVerified, RetirementBlocker.IdentityUnknown, RetirementBlocker.IdentityFailed);
        AddStateBlocker(blockers, input.AclFullChainVerified, RetirementBlocker.AclFullChainUnknown, RetirementBlocker.AclFullChainFailed);
        EvaluateLowPrivilegeEntries(blockers, input.LowPrivilegeEntries);
        AddStateBlocker(blockers, input.PauseVerified, RetirementBlocker.PauseUnknown, RetirementBlocker.PauseFailed);
        AddStateBlocker(blockers, input.DuplicatePreventionVerified, RetirementBlocker.DuplicatePreventionUnknown, RetirementBlocker.DuplicatePreventionFailed);
        AddStateBlocker(blockers, input.OfflineRollbackDrillVerified, RetirementBlocker.OfflineRollbackDrillUnknown, RetirementBlocker.OfflineRollbackDrillFailed);
        AddStateBlocker(blockers, input.CommunicationVerified, RetirementBlocker.CommunicationUnknown, RetirementBlocker.CommunicationFailed);

        return new RetirementPreparationResult(blockers.Count == 0, Array.AsReadOnly(blockers.ToArray()));
    }

    public static UpstreamCandidatesResult EvaluateUpstreamCandidates(UpstreamCandidatesInput input)
    {
        if (input is null || input.Candidates is null)
        {
            return new UpstreamCandidatesResult(
                Array.AsReadOnly(Array.Empty<UpstreamCandidateVerdict>()),
                Array.AsReadOnly(Array.Empty<string>()),
                Blocked: true,
                DirectAllowed: false);
        }

        var candidates = input.Candidates;
        var idCounts = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var candidate in candidates)
        {
            if (candidate is null || string.IsNullOrWhiteSpace(candidate.Id)) continue;
            idCounts[candidate.Id] = idCounts.TryGetValue(candidate.Id, out var count) ? count + 1 : 1;
        }

        var verdicts = new List<UpstreamCandidateVerdict>(candidates.Count);
        var eligibleIds = new List<string>();
        foreach (var candidate in candidates)
        {
            if (candidate is null)
            {
                verdicts.Add(new UpstreamCandidateVerdict(
                    string.Empty,
                    false,
                    AllCertificateDefects(EvidenceState.Unknown),
                    Array.AsReadOnly(new[] { UpstreamCandidateBlocker.MissingId })));
                continue;
            }

            var blockers = new List<UpstreamCandidateBlocker>(2);
            var id = candidate.Id;
            if (string.IsNullOrWhiteSpace(id))
            {
                blockers.Add(UpstreamCandidateBlocker.MissingId);
                id = string.Empty;
            }
            else if (idCounts.TryGetValue(id, out var count) && count > 1)
            {
                blockers.Add(UpstreamCandidateBlocker.DuplicateId);
            }

            var defects = new List<CertificateDefect>(CertificateAspects.Length);
            if (candidate.Certificate is null)
            {
                foreach (var aspect in CertificateAspects)
                {
                    defects.Add(new CertificateDefect(aspect, EvidenceState.Unknown));
                }
            }
            else
            {
                AddDefect(defects, CertificateAspect.Name, candidate.Certificate.Name);
                AddDefect(defects, CertificateAspect.Chain, candidate.Certificate.Chain);
                AddDefect(defects, CertificateAspect.Usage, candidate.Certificate.Usage);
                AddDefect(defects, CertificateAspect.Validity, candidate.Certificate.Validity);
                AddDefect(defects, CertificateAspect.Revocation, candidate.Certificate.Revocation);
            }

            var eligible = defects.Count == 0 && blockers.Count == 0;
            if (eligible) eligibleIds.Add(id);
            verdicts.Add(new UpstreamCandidateVerdict(
                id,
                eligible,
                Array.AsReadOnly(defects.ToArray()),
                Array.AsReadOnly(blockers.ToArray())));
        }

        var eligibleArray = eligibleIds.ToArray();
        return new UpstreamCandidatesResult(
            Array.AsReadOnly(verdicts.ToArray()),
            Array.AsReadOnly(eligibleArray),
            Blocked: eligibleArray.Length == 0,
            DirectAllowed: false);
    }

    public static ManagementAuthSwitchResult EvaluateManagementAuthSwitch(ManagementAuthSwitchInput input)
    {
        var blockers = new List<ManagementAuthBlocker>();
        if (input is null)
        {
            AddOnce(blockers, ManagementAuthBlocker.ManagementBindingUnknown);
            AddOnce(blockers, ManagementAuthBlocker.CredentialGenerationUnknown);
            foreach (var kind in RequiredCallerKinds) AddOnce(blockers, MissingCallerBlocker(kind));
            AddOnce(blockers, ManagementAuthBlocker.RollbackRevokedCredentialUnverified);
            AddOnce(blockers, ManagementAuthBlocker.RollbackExpiredDynamicRuleUnverified);
            return new ManagementAuthSwitchResult(false, Array.AsReadOnly(blockers.ToArray()));
        }

        if (input.Binding != ManagementEntry.LoopbackManagement)
        {
            AddOnce(blockers,
                !Enum.IsDefined(input.Binding) || input.Binding == ManagementEntry.Unknown
                    ? ManagementAuthBlocker.ManagementBindingUnknown
                    : ManagementAuthBlocker.ManagementBindingNotLoopback);
        }

        var currentGenerationValid = input.CurrentCredentialGeneration > 0;
        if (!currentGenerationValid)
        {
            AddOnce(blockers, ManagementAuthBlocker.CredentialGenerationInvalid);
        }

        var callers = input.Callers;
        if (callers is null)
        {
            foreach (var kind in RequiredCallerKinds) AddOnce(blockers, MissingCallerBlocker(kind));
        }
        else
        {
            var seenKinds = new HashSet<ManagementCallerKind>();
            var seenIdentities = new HashSet<string>(StringComparer.Ordinal);
            foreach (var caller in callers)
            {
                if (caller is null)
                {
                    AddOnce(blockers, ManagementAuthBlocker.UnknownCallerClass);
                    AddOnce(blockers, ManagementAuthBlocker.MissingCallerIdentity);
                    continue;
                }

                if (!Enum.IsDefined(caller.Kind))
                {
                    AddOnce(blockers, ManagementAuthBlocker.UnknownCallerClass);
                }
                else if (!seenKinds.Add(caller.Kind))
                {
                    AddOnce(blockers, ManagementAuthBlocker.DuplicateCallerClass);
                }

                if (string.IsNullOrWhiteSpace(caller.Identity))
                {
                    AddOnce(blockers, ManagementAuthBlocker.MissingCallerIdentity);
                }
                else if (!seenIdentities.Add(caller.Identity.Trim()))
                {
                    AddOnce(blockers, ManagementAuthBlocker.DuplicateCallerIdentity);
                }

                if (caller.Entry != ManagementEntry.LoopbackManagement)
                {
                    AddOnce(blockers, ManagementAuthBlocker.CallerEntryMisuse);
                }

                if (caller.CredentialGeneration <= 0 ||
                    (currentGenerationValid && caller.CredentialGeneration != input.CurrentCredentialGeneration))
                {
                    AddOnce(blockers, ManagementAuthBlocker.StaleCredentialGeneration);
                }
            }

            foreach (var kind in RequiredCallerKinds)
            {
                if (!seenKinds.Contains(kind)) AddOnce(blockers, MissingCallerBlocker(kind));
            }
        }

        if (input.Rollback is null)
        {
            AddOnce(blockers, ManagementAuthBlocker.RollbackRevokedCredentialUnverified);
            AddOnce(blockers, ManagementAuthBlocker.RollbackExpiredDynamicRuleUnverified);
        }
        else
        {
            AddRollbackBlocker(blockers, input.Rollback.RevokedCredentialNotRestored,
                ManagementAuthBlocker.RollbackRevokedCredentialUnverified,
                ManagementAuthBlocker.RollbackWouldReviveRevokedCredential);
            AddRollbackBlocker(blockers, input.Rollback.ExpiredDynamicRuleNotRestored,
                ManagementAuthBlocker.RollbackExpiredDynamicRuleUnverified,
                ManagementAuthBlocker.RollbackWouldReviveExpiredDynamicRule);
        }

        return new ManagementAuthSwitchResult(blockers.Count == 0, Array.AsReadOnly(blockers.ToArray()));
    }

    private static void EvaluateLowPrivilegeEntries(
        List<RetirementBlocker> blockers,
        IReadOnlyList<LowPrivilegeEntryEvidence>? entries)
    {
        if (entries is null)
        {
            AddOnce(blockers, RetirementBlocker.LowPrivilegeEntriesIncomplete);
            return;
        }

        var seen = new HashSet<LowPrivilegeEntryKind>();
        foreach (var entry in entries)
        {
            if (entry is null || !Enum.IsDefined(entry.Kind) || entry.Kind == LowPrivilegeEntryKind.Unknown)
            {
                AddOnce(blockers, RetirementBlocker.LowPrivilegeEntriesIncomplete);
                continue;
            }

            if (!seen.Add(entry.Kind))
            {
                AddOnce(blockers, RetirementBlocker.LowPrivilegeEntriesDuplicate);
            }

            AddStateBlocker(blockers, entry.State,
                RetirementBlocker.LowPrivilegeEntriesUnknown,
                RetirementBlocker.LowPrivilegeEntriesFailed);
        }

        foreach (var kind in RequiredLowPrivilegeEntries)
        {
            if (!seen.Contains(kind)) AddOnce(blockers, RetirementBlocker.LowPrivilegeEntriesIncomplete);
        }
    }

    private static void AddDefect(List<CertificateDefect> defects, CertificateAspect aspect, EvidenceState state)
    {
        if (state == EvidenceState.Passed) return;
        defects.Add(new CertificateDefect(aspect, state == EvidenceState.Failed ? EvidenceState.Failed : EvidenceState.Unknown));
    }

    private static IReadOnlyList<CertificateDefect> AllCertificateDefects(EvidenceState state)
    {
        var defects = new CertificateDefect[CertificateAspects.Length];
        for (var i = 0; i < CertificateAspects.Length; i++)
        {
            defects[i] = new CertificateDefect(CertificateAspects[i], state);
        }

        return Array.AsReadOnly(defects);
    }

    private static ManagementAuthBlocker MissingCallerBlocker(ManagementCallerKind kind) => kind switch
    {
        ManagementCallerKind.Reload => ManagementAuthBlocker.MissingReloadCaller,
        ManagementCallerKind.SwitchGroup => ManagementAuthBlocker.MissingSwitchGroupCaller,
        ManagementCallerKind.Guard => ManagementAuthBlocker.MissingGuardCaller,
        ManagementCallerKind.Recovery => ManagementAuthBlocker.MissingRecoveryCaller,
        ManagementCallerKind.Diagnostics => ManagementAuthBlocker.MissingDiagnosticsCaller,
        _ => ManagementAuthBlocker.UnknownCallerClass,
    };

    private static void AddRollbackBlocker(
        List<ManagementAuthBlocker> blockers,
        EvidenceState state,
        ManagementAuthBlocker unknown,
        ManagementAuthBlocker failed)
    {
        if (state == EvidenceState.Passed) return;
        AddOnce(blockers, state == EvidenceState.Failed ? failed : unknown);
    }

    private static void AddStateBlocker<T>(
        List<T> blockers,
        EvidenceState state,
        T unknown,
        T failed) where T : struct, Enum
    {
        if (state == EvidenceState.Passed) return;
        AddOnce(blockers, state == EvidenceState.Failed ? failed : unknown);
    }

    private static void AddOnce<T>(List<T> blockers, T blocker) where T : struct, Enum
    {
        if (!blockers.Contains(blocker)) blockers.Add(blocker);
    }
}
