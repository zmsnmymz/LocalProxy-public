using System.Text;
using System.Text.Json;

namespace DshProxy.Core;

public static class Compiler
{
    static readonly Lazy<string> Template = new(() =>
    {
        using var helpers = typeof(Compiler).Assembly.GetManifestResourceStream("DshProxy.Core.pac-address.js")!;
        using var prefix = new StreamReader(helpers);
        using var stream = typeof(Compiler).Assembly.GetManifestResourceStream("DshProxy.Core.pac.js")!;
        using var reader = new StreamReader(stream);
        return prefix.ReadToEnd() + reader.ReadToEnd();
    });
    internal static string PacBody=>Template.Value;
    public static string Endpoint(Entry entry) => entry == Entry.Phone ? "192.0.2.25:49191" : "127.0.0.1:49191";
    public static string Script(Policy policy, Entry entry, Mode mode)
    {
        if (entry == Entry.Explicit) throw new ArgumentException("显式入口无 PAC");
        var rows = policy.Rules.Where(r => r.Client(entry, mode) != Pac.F ||
             policy.Rules.Any(p => !p.Exact && p.Priority > r.Priority && r.Domains.Any(p.Applies)))
             .Select(r => new object[] { r.Exact, r.Domains, r.Client(entry,mode).ToString() });
        return $"var ONLY=\"PROXY {Endpoint(entry)}\", FALLBACK=ONLY+\"; DIRECT\", BLOCK=\"PROXY 192.0.2.1:1\";\n" +
            $"var RULES={JsonSerializer.Serialize(rows)};\n" + Template.Value;
    }

    // All generated branches are non-forwarding. The log differentiates the selected group.
    public static string Kernel(Policy p, Mode mode, bool reservedNames = false)
    {
        var b = new StringBuilder("""
            allow-lan: false
            bind-address: '127.0.0.1'
            mode: rule
            ipv6: true
            log-level: debug
            find-process-mode: off
            geo-auto-update: false
            tun: {enable: false}
            dns: {enable: false}
            profile: {store-selected: false, store-fake-ip: false}
            proxy-groups:
            """);
        b.AppendLine();
        foreach (var g in new[]{"Dedicated","General","Direct","Download","Regional","Strict","Unknown"})
            b.AppendLine($"  - {{name: LAB_{g}, type: select, proxies: [REJECT]}}");
        b.AppendLine("rules:");
        string Suffix(string d) => reservedNames ? d + ".invalid" : d;
        foreach (var r in p.Rules)
        {
            var target = mode == Mode.Strict && r.Steam && r.Core == Route.General ? "Strict" : r.Core.ToString();
            foreach (var d in r.Domains)
                b.AppendLine($"  - {(r.Exact ? "DOMAIN" : "DOMAIN-SUFFIX")},{Suffix(d)},LAB_{target}");
        }
        foreach (var d in new[] {"localhost","lan","local"})
            b.AppendLine($"  - {(d=="localhost" ? "DOMAIN" : "DOMAIN-SUFFIX")},{Suffix(d)},LAB_Direct");
        foreach (var net in new[]{"127.0.0.0/8","10.0.0.0/8","172.16.0.0/12","192.168.0.0/16","169.254.0.0/16",
            "::1/128","fc00::/7","fe80::/10"})
            b.AppendLine($"  - {(net.Contains(':') ? "IP-CIDR6" : "IP-CIDR")},{net},LAB_Direct,no-resolve");
        b.AppendLine("  - MATCH,REJECT");
        return b.ToString();
    }
}
