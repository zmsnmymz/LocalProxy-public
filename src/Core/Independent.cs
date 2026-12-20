using System.Security.Cryptography;
using System.Text;

namespace DshProxy.Core;

public enum AppIdentity { Missing, OrdinaryVerified, DownloaderVerified }
public enum AddressProof { Missing, RegionalHit, RegionalMiss, Conflict }
public sealed record SiteFixture(string Version,string Semantics,string Content)
{
    // The only admissible proof corpus is the closed-world laboratory. Never supplied by live observation.
    public static readonly SiteFixture Pinned=new("v3","label-v1",
        "full:keep.sites.invalid=General|suffix:sites.invalid=Direct|suffix:fetch.invalid=Download");
    public bool Trusted => Version=="v3" && Semantics=="label-v1" && Content?.Length is >0 and <256 &&
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes($"{Version}|{Semantics}|{Content}")))
        =="C1B0FDEA661F532859030E02E64B944D7A083B0D29AFE09B3BFC3949A348D430";
    internal Route Match(string domain){
        foreach(var item in Content.Split('|')){
            var fields=item.Split(':','=');
            if(domain==fields[1] || fields[0]=="suffix" && domain.EndsWith("."+fields[1],StringComparison.Ordinal))
                return Enum.Parse<Route>(fields[2]);
        }
        return Route.Unknown;
    }
}
public sealed record IndependentInput(Host Host,AppIdentity Identity=AppIdentity.Missing,
    SiteFixture? Sites=null, AddressProof Address=AddressProof.Missing, bool EarlierRuleUnresolved=false);
public sealed record Candidate(Route Exit,string Code,string Evidence)
{
    public bool Certain=>Exit is Route.Direct or Route.General or Route.Dedicated or Route.Download;
    public string Caption=>Exit switch{Route.Dedicated=>"AI 专用线路",Route.General=>"通用线路",
        Route.Direct=>"本地直连",Route.Download=>"下载线路",_=>"未知"};
}

public static class Independent
{
    // No V1 classifier, rule label, chain, selected group or result can enter this method.
    public static Candidate Decide(Policy policy,IndependentInput input){
        static Candidate Lack(string detail)=>new(Route.Unknown,"?",detail);
        var h=input.Host;
        if(h.Kind==HostKind.Invalid)return Lack("缺少可核实的主机");
        if(h.Local)return new(Route.Direct,"LOCAL","本机或局域网地址");
        if(h.Kind!=HostKind.Domain)return Lack("只有地址，无法确定业务域名");
        var rule=policy.Match(h);
        if(rule.Id!="DEFAULT"){
            if(rule.Core==Route.Regional)return Lack("该业务还需要地址库证据");
            return new(rule.Core,rule.Id,rule.Exact?"精确业务域名":"业务域名后缀");
        }
        if(!h.Name.EndsWith(".invalid",StringComparison.Ordinal) || input.Sites is null)
            return Lack(input.Identity==AppIdentity.Missing?"未核实程序身份和站点库":"缺少可核实的站点库");
        if(!input.Sites.Trusted)return Lack("站点库版本、语义或摘要不一致");
        if(input.EarlierRuleUnresolved)return Lack("不能排除更早的规则");
        var site=input.Sites.Match(h.Name);
        if(site==Route.Download){
            if(input.Identity==AppIdentity.DownloaderVerified)
                return new(Route.Download,"LAB-DL","受信下载程序与下载集合同时命中");
            if(input.Identity!=AppIdentity.OrdinaryVerified)return Lack("可能命中下载例外，程序身份不足");
        }else if(site!=Route.Unknown)return new(site,"LAB-SITE","固定站点库按顺序匹配");
        if(input.Address==AddressProof.RegionalHit)return new(Route.Direct,"LAB-REGION","地址库已确认命中");
        if(input.Address!=AddressProof.RegionalMiss)return Lack("地址证据缺失或冲突");
        if(input.Identity!=AppIdentity.OrdinaryVerified)return Lack("未排除程序专用规则");
        return new(Route.General,"LAB-LAST","域名、站点、地址、程序例外均已排除");
    }
    public static string? SelectLab(Candidate candidate,bool readyA,bool readyB)=>
        candidate.Exit!=Route.Dedicated?null:readyA?"A":readyB?"B":null;
}
