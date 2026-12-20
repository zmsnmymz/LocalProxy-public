using System.Text.Json;
using DshProxy.Core;
using DshProxy.Runtime;
using Xunit;

namespace DshProxy.Specs;

public sealed class ProtectedTrafficV4Tests
{
    static readonly Policy P = Samples.Load();
    static readonly string[] Protected = Policy.Protected;
    const string Relay = "198.51.100.7:4500";
    const string RelayIp = "198.51.100.7";
    const string GameRule = "((OR,((SrcIPCIDR,127.0.0.1/32)||(SrcIPCIDR,::1/128)))&&(RuleSet,uu-session))";

    sealed class MutableClock : IClock
    {
        public long Seconds { get; set; }
    }

    static JsonElement Json(string s) => JsonSerializer.Deserialize<JsonElement>(s);

    static IndependentInput Known(string host) =>
        new(Host.Parse(host), AppIdentity.OrdinaryVerified, SiteFixture.Pinned, AddressProof.RegionalMiss);

    static Candidate Pick(IndependentInput input) => Independent.Decide(P, input);

    static JsonElement Frame(string host, string process, string chains, string rule) =>
        Json("{\"downloadTotal\":0,\"uploadTotal\":0,\"connections\":[{\"metadata\":{\"host\":\"" + host +
             "\",\"process\":\"" + process + "\"},\"chains\":" + chains + ",\"rule\":\"" + rule + "\"}]}");

    [Fact]
    public void SuspectedChatGptThreeStates_AreDistinctAndEvidenceBounded()
    {
        // 已知受保护域名：即使程序身份、站点库和地址证据全部缺失，保护规则仍直接命中。
        var known = Pick(new IndependentInput(Host.Parse("chatgpt.com")));
        Assert.Equal("AI", known.Code);
        Assert.Equal(Route.Dedicated, known.Exit);
        Assert.Equal("业务域名后缀", known.Evidence);
        Assert.True(known.Certain);
        Assert.Equal("AI 专用线路", known.Caption);

        // 明确普通目标：只有完整排除站点、地址和程序例外后才允许落到通用兜底。
        var ordinary = Pick(Known("unknown.invalid"));
        Assert.Equal("LAB-LAST", ordinary.Code);
        Assert.Equal(Route.General, ordinary.Exit);
        Assert.Equal("域名、站点、地址、程序例外均已排除", ordinary.Evidence);
        Assert.True(ordinary.Certain);
        Assert.Equal("通用线路", ordinary.Caption);

        // 仅程序名缺域名：程序名不能替代业务域名，也不能产生确定出口。
        var programOnly = Pick(Known("codex.exe"));
        Assert.Equal("?", programOnly.Code);
        Assert.Equal(Route.Unknown, programOnly.Exit);
        Assert.Equal("缺少可核实的站点库", programOnly.Evidence);
        Assert.False(programOnly.Certain);
        Assert.Equal("未知", programOnly.Caption);

        var noHost = Pick(new IndependentInput(default, AppIdentity.OrdinaryVerified, SiteFixture.Pinned,
            AddressProof.RegionalHit));
        Assert.Equal("?", noHost.Code);
        Assert.Equal(Route.Unknown, noHost.Exit);
        Assert.Equal("缺少可核实的主机", noHost.Evidence);
        Assert.False(noHost.Certain);
    }

    [Fact]
    public void ChangingV1HitAndExitNeverChangesIndependentCandidate()
    {
        var states = new[]
        {
            new SyntheticCase(1, new IndependentInput(Host.Parse("chatgpt.com"), AppIdentity.OrdinaryVerified,
                SiteFixture.Pinned, AddressProof.RegionalMiss), "域名后缀", Route.Dedicated),
            new SyntheticCase(2, new IndependentInput(Host.Parse("unknown.invalid"), AppIdentity.OrdinaryVerified,
                SiteFixture.Pinned, AddressProof.RegionalMiss), "最终兜底", Route.General),
            new SyntheticCase(3, new IndependentInput(Host.Parse("codex.exe"), AppIdentity.OrdinaryVerified,
                SiteFixture.Pinned, AddressProof.RegionalMiss), "进程名", Route.Dedicated),
        };
        string[] priorKinds = ["域名后缀", "最终兜底", "站点库", "GeoSite", "ProcessName", "Match", "无关"];
        foreach (var state in states)
        {
            var baseline = SyntheticBaseline.Evaluate(P, state);
            foreach (var kind in priorKinds)
            foreach (var exit in Enum.GetValues<Route>())
            {
                var changed = SyntheticBaseline.Evaluate(P, state with { PriorKind = kind, PriorExit = exit });
                Assert.Equal(baseline.Candidate, changed.Candidate);
                var expected = !baseline.Candidate.Certain || exit is Route.Unknown or Route.Regional
                    ? Difference.Insufficient
                    : baseline.Candidate.Exit == exit ? Difference.Same : Difference.Unexplained;
                Assert.Equal(expected, changed.Result);
            }
        }
    }

    [Fact]
    public void V1LabelsAndObservedExitsDoNotAlterCandidateInProjection()
    {
        var catalog = Catalog.Read(new(), Json("""
        {"rules":[
          {"type":"DomainSuffix","payload":"openai.com","proxy":"P"},
          {"type":"DomainSuffix","payload":"steamcommunity.com","proxy":"Q"}
        ]}
        """));
        catalog.SetGroups(Json("""
        {"proxies":[
          {"name":"P","all":["X"],"now":"X"},
          {"name":"Q","all":["Y"],"now":"Y"}
        ]}
        """));

        var direct = catalog.Project(P, Frame("chatgpt.com", "", "[\"DIRECT\"]", "DomainSuffix"), default);
        var proxy = catalog.Project(P, Frame("chatgpt.com", "", "[\"X\",\"P\"]", "GeoSite"), default);
        var otherExit = catalog.Project(P, Frame("chatgpt.com", "", "[\"Y\",\"Q\"]", "ProcessName"), default);
        foreach (var view in new[] { direct, proxy, otherExit })
        {
            var flow = Assert.Single(view.Apps);
            Assert.Equal("AI", flow.Code);
            Assert.Equal("专用组", flow.Expected);
            Assert.Equal("业务域名", flow.Basis);
            Assert.Equal("仅出口类别明确", flow.PolicyConfidence);
        }
        Assert.Equal(Difference.Unexplained, direct.Apps.Single().Difference);
        Assert.Equal(Difference.Same, proxy.Apps.Single().Difference);
        Assert.Equal(Difference.Unexplained, otherExit.Apps.Single().Difference);

        var noHostDirect = catalog.Project(P, Frame("", "codex.exe", "[\"DIRECT\"]", "ProcessName"), default);
        var noHostProxy = catalog.Project(P, Frame("", "codex.exe", "[\"X\",\"P\"]", "Match"), default);
        foreach (var view in new[] { noHostDirect, noHostProxy })
        {
            var flow = Assert.Single(view.Apps);
            Assert.Equal("Codex", flow.App);
            Assert.Equal("程序名推测", flow.Basis);
            Assert.Equal("?", flow.Code);
            Assert.Equal("未知", flow.Expected);
            Assert.Equal("程序名推测", flow.ApplicationConfidence);
            Assert.Equal("策略未知", flow.PolicyConfidence);
            Assert.Equal(Difference.Insufficient, flow.Difference);
        }
    }

    [Fact]
    public void IncompleteOrConflictingSiteAndAddressEvidenceNeverFallsBack()
    {
        var unknown = Known("unknown.invalid");
        foreach (var sites in new SiteFixture?[]
                 {
                     null,
                     SiteFixture.Pinned with { Version = "v2" },
                     SiteFixture.Pinned with { Semantics = "substring" },
                     SiteFixture.Pinned with { Content = SiteFixture.Pinned.Content + "x" },
                     new SiteFixture("v3", "label-v1", ""),
                 })
        {
            var c = Pick(unknown with { Sites = sites });
            Assert.Equal("?", c.Code);
            Assert.Equal(Route.Unknown, c.Exit);
            Assert.False(c.Certain);
        }
        Assert.Equal("缺少可核实的站点库", Pick(unknown with { Sites = null }).Evidence);
        Assert.Equal("站点库版本、语义或摘要不一致",
            Pick(unknown with { Sites = (SiteFixture.Pinned with { Version = "v2" }) }).Evidence);

        foreach (var address in new[] { AddressProof.Missing, AddressProof.Conflict })
        {
            var c = Pick(unknown with { Address = address });
            Assert.Equal("?", c.Code);
            Assert.Equal(Route.Unknown, c.Exit);
            Assert.False(c.Certain);
            Assert.Equal("地址证据缺失或冲突", c.Evidence);
        }
        Assert.Equal(Route.Direct, Pick(unknown with { Address = AddressProof.RegionalHit }).Exit);
        Assert.Equal("LAB-REGION", Pick(unknown with { Address = AddressProof.RegionalHit }).Code);
        Assert.Equal(Route.General, Pick(unknown with { Address = AddressProof.RegionalMiss }).Exit);
        Assert.Equal("LAB-LAST", Pick(unknown with { Address = AddressProof.RegionalMiss }).Code);

        // 身份不足不能把未知目标推成通用或下载；只有受信下载程序与下载集合同时命中才是 Download。
        foreach (var identity in new[] { AppIdentity.Missing, AppIdentity.DownloaderVerified })
        {
            var c = Pick(unknown with { Identity = identity });
            Assert.Equal("?", c.Code);
            Assert.Equal(Route.Unknown, c.Exit);
            Assert.False(c.Certain);
            Assert.Equal("未排除程序专用规则", c.Evidence);
        }
        var download = Known("a.fetch.invalid");
        var trustedDownload = Pick(download with { Identity = AppIdentity.DownloaderVerified });
        Assert.Equal(Route.Download, trustedDownload.Exit);
        Assert.Equal("LAB-DL", trustedDownload.Code);
        var ambiguous = Pick(download with { Identity = AppIdentity.Missing });
        Assert.Equal("?", ambiguous.Code);
        Assert.Equal(Route.Unknown, ambiguous.Exit);
        Assert.Equal("可能命中下载例外，程序身份不足", ambiguous.Evidence);
        foreach (var address in new[] { AddressProof.Missing, AddressProof.Conflict })
        {
            var c = Pick(download with { Address = address });
            Assert.Equal("?", c.Code);
            Assert.Equal(Route.Unknown, c.Exit);
            Assert.Equal("地址证据缺失或冲突", c.Evidence);
        }
        Assert.Equal("站点库版本、语义或摘要不一致",
            Pick(download with
            {
                Identity = AppIdentity.DownloaderVerified,
                Sites = (SiteFixture.Pinned with { Version = "v2" }),
            }).Evidence);

        // 站点库是封闭实验室数据；非 .invalid 目标不能套用站点库。
        var nonLab = Pick(Known("example.org"));
        Assert.Equal("?", nonLab.Code);
        Assert.Equal(Route.Unknown, nonLab.Exit);
        Assert.False(nonLab.Certain);
        Assert.Equal("缺少可核实的站点库", nonLab.Evidence);

        // 地域策略缺独立地址证据时，即使传入 RegionalHit 也不能乱给直连或通用。
        foreach (var address in Enum.GetValues<AddressProof>())
        {
            var c = Pick(Known("www.bilibili.com") with { Address = address });
            Assert.Equal("?", c.Code);
            Assert.Equal(Route.Unknown, c.Exit);
            Assert.Equal("该业务还需要地址库证据", c.Evidence);
        }
        var regional = new Router(P).Explain("www.bilibili.com", Entry.Explicit);
        Assert.Equal(Route.Regional, regional.Core);
        Assert.Equal(Outcome.Unknown, regional.Result);
        Assert.Equal("不确定", regional.Confidence);

        // 明确策略规则不受站点库或地址库缺失/冲突影响，不能被错误降级。
        foreach (var host in Protected.Concat(new[] { "store.steampowered.com", "steamcommunity.com" }))
        {
            var c = Pick(new IndependentInput(Host.Parse(host)));
            Assert.True(c.Certain);
            Assert.NotEqual(Route.Unknown, c.Exit);
        }
    }

    [Fact]
    public void WarThunderLeaseCannotCaptureProtectedOrSteamTargets()
    {
        var router = new Router(P);
        var relay = Host.Parse(Relay);
        Assert.Equal(HostKind.IPv4, relay.Kind);
        Assert.Equal(4500, relay.Port.GetValueOrDefault());
        var clock = new MutableClock { Seconds = 5 };
        var receiver = new LeaseReceiver(clock);
        var lease = new Sessions(clock).Observe(
            new Observation(5, UuState.Active,"WT","a",1,true,true,[Relay]));
        Assert.True(lease.IsLive(5));
        Assert.True(lease.WouldYield(5, lease.Identity, "WT", Entry.Explicit, Relay));
        Assert.False(lease.WouldYield(5, lease.Identity, "WT", Entry.Explicit, RelayIp));
        Assert.False(lease.WouldYield(5, lease.Identity, "WT", Entry.Phone, Relay));
        Assert.False(lease.WouldYield(5, lease.Identity, "MD", Entry.Explicit, Relay));
        Assert.False(lease.WouldYield(5, "other", "WT", Entry.Explicit, Relay));
        Assert.False(lease.WouldYield(5, lease.Identity, "WT", Entry.Explicit, RelayIp + ":4501"));

        Assert.True(receiver.Offer(lease));
        Assert.True(receiver.WouldMatch(lease.Identity, "WT", Entry.Explicit, Relay));
        Assert.False(receiver.WouldMatch(lease.Identity, "WT", Entry.Phone, Relay));

        foreach (var domain in Protected.Concat(new[] { "auth.openai.com", "api.openai.com" }))
        {
            Assert.False(lease.WouldYield(5, lease.Identity, "WT", Entry.Explicit, domain + ":443"));
            Assert.False(lease.WouldYield(5, lease.Identity, "WT", Entry.Explicit, domain + ":4500"));
            Assert.False(receiver.WouldMatch(lease.Identity, "WT", Entry.Explicit, domain + ":443"));
            var own = Independent.Decide(P, Known(domain));
            Assert.Equal(Route.Dedicated, own.Exit);
            Assert.Equal("AI", own.Code);
            foreach (var mode in new[] { Mode.Compatible, Mode.Strict })
            {
                var explicitDecision = router.Explain(domain, Entry.Explicit, mode, Failure.Upstream);
                Assert.Equal("AI", explicitDecision.Id);
                Assert.Equal(Route.Dedicated, explicitDecision.Core);
                Assert.Equal(Pac.Skip, explicitDecision.Pac);
                Assert.False(explicitDecision.CanFallback);
                Assert.Equal(Outcome.Blocked, explicitDecision.Result);
                foreach (var entry in new[] { Entry.Desktop, Entry.Phone })
                {
                    var normal = router.Explain(domain, entry, mode);
                    Assert.Equal("AI", normal.Id);
                    Assert.Equal(Route.Dedicated, normal.Core);
                    Assert.Equal(Pac.P, normal.Pac);
                    Assert.False(normal.CanFallback);
                    Assert.Equal(Outcome.Dedicated, normal.Result);
                    Assert.Equal(Outcome.Blocked, router.Explain(domain, entry, mode, Failure.Upstream).Result);
                    Assert.Equal(Outcome.Blocked, router.Explain(domain, entry, mode, Failure.Local).Result);
                }
            }
        }

        Assert.Equal("api.openai.com", Samples.Resolve("codex"));
        Assert.Equal("chatgpt.com", Samples.Resolve("chatgpt"));
        Assert.Equal("store.steampowered.com", Samples.Resolve("steam"));
        Assert.Equal("steamcommunity.com", Samples.Resolve("market"));

        foreach (var (host, id) in new[] { ("store.steampowered.com", "STORE"), ("steamcommunity.com", "COMMUNITY") })
        {
            Assert.False(lease.WouldYield(5, lease.Identity, "WT", Entry.Explicit, host + ":443"));
            Assert.False(receiver.WouldMatch(lease.Identity, "WT", Entry.Explicit, host + ":443"));
            var own = Independent.Decide(P, Known(host));
            Assert.Equal(id, own.Code);
            Assert.Equal(Route.General, own.Exit);
            Assert.True(own.Certain);
            foreach (var mode in new[] { Mode.Compatible, Mode.Strict })
            {
                var canFallback = mode == Mode.Compatible;
                var expectedPac = canFallback ? Pac.F : Pac.P;
                foreach (var entry in new[] { Entry.Desktop, Entry.Phone })
                {
                    var normal = router.Explain(host, entry, mode);
                    Assert.Equal(id, normal.Id);
                    Assert.Equal(Route.General, normal.Core);
                    Assert.Equal(expectedPac, normal.Pac);
                    Assert.Equal(canFallback, normal.CanFallback);
                    Assert.Equal(Outcome.General, normal.Result);
                    Assert.Equal(canFallback ? Outcome.Direct : Outcome.Blocked,
                        router.Explain(host, entry, mode, Failure.Upstream).Result);
                    Assert.Equal(canFallback ? Outcome.Direct : Outcome.Blocked,
                        router.Explain(host, entry, mode, Failure.Local).Result);
                }
                var explicitNormal = router.Explain(host, Entry.Explicit, mode);
                Assert.Equal(Pac.Skip, explicitNormal.Pac);
                Assert.Equal(canFallback, explicitNormal.CanFallback);
                Assert.Equal(Outcome.Blocked, router.Explain(host, Entry.Explicit, mode, Failure.Local).Result);
                Assert.Equal(canFallback ? Outcome.Direct : Outcome.Blocked,
                    router.Explain(host, Entry.Explicit, mode, Failure.Upstream).Result);
            }
        }

        clock.Seconds = 10;
        Assert.False(receiver.WouldMatch(lease.Identity, "WT", Entry.Explicit, Relay));
    }

    [Fact]
    public void PhonePacHasNoGameRelayAndMatchesCompatibleStrictBoundaries()
    {
        foreach (var mode in new[] { Mode.Compatible, Mode.Strict })
        {
            var bundle = Bundle.Build(P, mode);
            bundle.Verify(P);
            Assert.Equal(Compiler.Script(P, Entry.Phone, mode), bundle.Phone);
            Assert.Equal(bundle.Phone, bundle.Files()["phone.pac"]);
            Assert.DoesNotContain(Relay, bundle.Phone, StringComparison.Ordinal);
            Assert.DoesNotContain(RelayIp, bundle.Phone, StringComparison.Ordinal);

            foreach (var entry in new[] { Entry.Desktop, Entry.Phone })
            {
                var body = entry == Entry.Desktop ? bundle.Desktop : bundle.Phone;
                Assert.DoesNotContain(Relay, body, StringComparison.Ordinal);
                Assert.DoesNotContain(RelayIp, body, StringComparison.Ordinal);
                var vm = new JsPac(body, entry);
                foreach (var domain in Protected)
                {
                    Assert.Equal(Pac.P, vm.Evaluate(domain));
                    Assert.Equal(Pac.P, vm.Evaluate("x." + domain));
                    Assert.Equal(Pac.F, vm.Evaluate(domain + ".example.invalid"));
                    Assert.Equal(Pac.F, vm.Evaluate("not" + domain));
                }
                var steamPac = mode == Mode.Compatible ? Pac.F : Pac.P;
                Assert.Equal(steamPac, vm.Evaluate("store.steampowered.com"));
                Assert.Equal(steamPac, vm.Evaluate("steamcommunity.com"));
                var router = new Router(P);
                foreach (var name in new[]
                         {
                             "store.steampowered.com.example.invalid",
                             "steamcommunity.com.example.invalid",
                             "10.steampowered.com",
                             "127.example.com",
                             "openai.com.example.invalid",
                             "api.openai.com.example.invalid",
                         })
                {
                    var decision = router.Explain(name, entry, mode);
                    Assert.Equal(decision.Pac, vm.Evaluate(name));
                    if (name is "10.steampowered.com" or "127.example.com")
                    {
                        Assert.Equal(HostKind.Domain, decision.Input);
                        Assert.NotEqual(Pac.D, decision.Pac);
                    }
                }
                Assert.Equal(Pac.F, vm.Evaluate(RelayIp));
                Assert.Equal(Pac.D, vm.Evaluate("127.0.0.1"));
            }
        }
    }

    [Fact]
    public void GameRuleAndSharedRelayIpDoNotMisclassifyProtectedDomains()
    {
        var catalog = Catalog.Read(new(), Json("""
        {"rules":[
          {"type":"AND","payload":"((OR,((SrcIPCIDR,127.0.0.1/32)||(SrcIPCIDR,::1/128)))&&(RuleSet,uu-session))","proxy":"DIRECT"},
          {"type":"DomainSuffix","payload":"openai.com","proxy":"P"},
          {"type":"DomainSuffix","payload":"store.steampowered.com","proxy":"Q"},
          {"type":"DomainSuffix","payload":"steamcommunity.com","proxy":"Q"}
        ]}
        """));
        catalog.SetGroups(Json("""
        {"proxies":[
          {"name":"P","all":["X"],"now":"X"},
          {"name":"Q","all":["Y"],"now":"Y"}
        ]}
        """));

        string GameConn(string host, string process) =>
            "{\"metadata\":{\"host\":\"" + host + "\",\"destinationIP\":\"" + RelayIp +
            "\",\"process\":\"" + process + "\"},\"chains\":[\"DIRECT\"],\"rule\":\"AND\",\"rulePayload\":\"" +
            GameRule + "\"}";

        var view = catalog.Project(P, Json("{\"downloadTotal\":0,\"uploadTotal\":0,\"connections\":[" +
            GameConn("chatgpt.com", "aces.exe") + "," +
            GameConn("api.openai.com", "codex.exe") + "," +
            GameConn("store.steampowered.com", "aces.exe") + "," +
            GameConn("steamcommunity.com", "aces.exe") + "," +
            GameConn("warthunder.com", "aces.exe") + "]}"), default);

        Assert.Equal(5, view.GameSignals);
        Assert.Equal(new ComparisonCounts(1, 0, 0, 4, 0), view.Counts);
        Assert.Equal(5, view.Apps.Length);

        var chatgpt = Assert.Single(view.Apps, f => f.Code == "AI" && f.App == "战争雷霆");
        Assert.Equal("专用组", chatgpt.Expected);
        Assert.Equal(Difference.Unexplained, chatgpt.Difference);
        Assert.Equal("程序名推测", chatgpt.ApplicationConfidence);
        Assert.Equal("仅出口类别明确", chatgpt.PolicyConfidence);
        Assert.Equal("游戏会话规则", chatgpt.SourceRule);
        Assert.Equal("本地直连", chatgpt.Path);

        var codex = Assert.Single(view.Apps, f => f.Code == "AI" && f.App == "Codex");
        Assert.Equal("专用组", codex.Expected);
        Assert.Equal(Difference.Unexplained, codex.Difference);
        Assert.Equal("程序名推测", codex.ApplicationConfidence);

        foreach (var code in new[] { "STORE", "COMMUNITY" })
        {
            var steam = Assert.Single(view.Apps, f => f.Code == code);
            Assert.Equal("通用组", steam.Expected);
            Assert.Equal(Difference.Unexplained, steam.Difference);
            Assert.Equal("游戏会话规则", steam.SourceRule);
        }

        var wt = Assert.Single(view.Apps, f => f.Code == "WT");
        Assert.Equal("本地直连", wt.Expected);
        Assert.Equal(Difference.Same, wt.Difference);
        Assert.Equal("战争雷霆", wt.App);
    }
}
