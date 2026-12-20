using DshProxy.Core;
using DshProxy.Runtime;
using System.Text;
using System.Security.Cryptography;
namespace DshProxy.Cli;

internal sealed class OfflineEvidence : IClock
{
    public long Seconds {get;set;}=1;
    static string Hash(string text)=>Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text)));
    public static string Report(Policy p){
        var report=new StringBuilder("仅使用内存中的合成输入。没有连接客户端或访问系统缓存。\n");
        var router=new Router(p);
        const string relay="192.0.2.40";
        foreach(var mode in new[]{Mode.Compatible,Mode.Strict}){
            report.AppendLine($"\n策略 {p.Version(mode)}    D 直接    F 代理可回退    P 仅代理");
            foreach(var entry in new[]{Entry.Desktop,Entry.Phone}){
                var before=Compiler.Script(p,entry,mode);
                var clock=new OfflineEvidence();
                var sessions=new Sessions(clock);
                var start=new GameScript().Apply(GameAction.Start);
                var auth=sessions.Observe(start);
                if(!auth.WouldYield(1,auth.Identity,"WT",Entry.Explicit,start.Relays![0]))throw new InvalidDataException();
                var active=Compiler.Script(p,entry,mode);
                var resident=new JsPac(active,entry);
                var response=resident.Evaluate(relay);
                // Evaluate the same synthetic response before expiry, after expiry, then in a new VM.
                // Never publish this negative control, even in a preview bundle.
                const string signature="function FindProxyForURL(url, host) {";
                string unsafeBody=before.Replace(signature,signature+" if (host==='192.0.2.40') return 'DIRECT';");
                var stale=entry==Entry.Desktop?new JsPac(unsafeBody,entry):null;
                var activeOld=stale?.Evaluate(relay);
                clock.Seconds=6;
                if(sessions.Current.IsLive(6))throw new InvalidDataException();
                var after=Compiler.Script(Samples.Load(),entry,mode);
                var cached=resident.Evaluate(relay);
                var restarted=new JsPac(active,entry).Evaluate(relay);
                if(before!=active || active!=after || active.Contains(relay) || active.Contains(auth.Identity)
                    || response!=cached || cached!=restarted || response!=router.Explain(relay,entry,mode).Pac)
                    throw new InvalidDataException("静态脚本不一致");
                report.AppendLine($"{entry} SHA-256 {Hash(active)} 签发前、有效中、到期重新生成正文一致，无中继。脚本求值 {response} → 缓存 {cached} → 重载旧正文 {restarted}");
                if(stale!=null){
                    var first=stale.Evaluate(relay);
                    var second=new JsPac(unsafeBody,entry).Evaluate(relay);
                    if(activeOld!=Pac.D || first!=Pac.D || second!=Pac.D || response==Pac.D)throw new InvalidDataException("缓存对照失效");
                    report.AppendLine($"反例 synthetic-legacy  SHA-256 {Hash(unsafeBody)}  无期限旧正文在会话有效时 {activeOld}，会话过期后 {first}，新解释器重读仍 {second}。禁止动态 PAC。");
                }
            }
            report.AppendLine("目标 | 规则 | 桌面 | 手机 | 显式 | 上游异常的显式结果");
            var desktop=new JsPac(Compiler.Script(p,Entry.Desktop,mode),Entry.Desktop);
            var phone=new JsPac(Compiler.Script(p,Entry.Phone,mode),Entry.Phone);
            foreach(string name in new[]{"chatgpt.com","api.openai.com","auth0.com","store.steampowered.com","steamcommunity.com",
                "login.steampowered.com","steamcontent.com","dl.steam.clngaa.com","steamstatic.com","cm.steamserver.net","steamconnecttest.com",
                "battleye.com","cdn.battleye.com","warthunder.com","auth.gaijinent.com","yugioh-masterduel.konami.net","bilibili.com","api.bilibili.com","other.invalid"}){
                var d=router.Explain(name,Entry.Explicit,mode,Failure.Upstream);
                report.AppendLine($"{name} | {d.Id} | {desktop.Evaluate(name)} | {phone.Evaluate(name)} | {d.Core} | {d.Result}");
            }
        }
        report.AppendLine("\n合成反例   程序名线索均为 ChatGPT，旧线路标签均为通用。通用不代表直连。");
        foreach(var (label,input,want) in new (string,IndependentInput,Route)[]{
            ("核实保护域",new(Host.Parse("chatgpt.com")),Route.Dedicated),
            ("核实普通目标",new(Host.Parse("ordinary.invalid"),AppIdentity.OrdinaryVerified,SiteFixture.Pinned,AddressProof.RegionalMiss),Route.General),
            ("只有程序名",new(Host.Parse(null)),Route.Unknown)}){
            var c=Independent.Decide(p,input);
            if(c.Exit!=want)throw new InvalidDataException("合成反例不符");
            report.AppendLine($"{label}    预期 {want}    实际 {c.Exit}    {c.Evidence}");
        }
        return report.ToString();
    }
}
