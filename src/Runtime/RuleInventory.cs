using System.Text.Json;
namespace DshProxy.Runtime;

internal static class RuleInventory
{
    internal static bool IsGameRule(string payload)=>payload.Replace(" ","")=="((OR,((SrcIPCIDR,127.0.0.1/32)||(SrcIPCIDR,::1/128)))&&(RuleSet,uu-session))";
    // Independent of the server-provided order labels. Never export rule payloads from a live profile.
    internal static ExtraCheck[] Check(JsonElement[] rows,Func<string,string> role)
    {
        List<ExtraCheck> results=[];
        const string direct="本地直连",general="通用组",dedicated="专用组";
        void Check(int id,string type,string title,string target,string handling,Func<string,bool> test){
            var item=rows.ElementAtOrDefault(id-1);
            var actual=item.Val("proxy");
            bool verified=item.Val("type")==type && test(item.Val("payload",1024)) &&
                (target=="下载器"?SameDownload(actual):role(actual)==target);
            results.Add(new(id,type,title,verified,handling));
        }
        bool SameDownload(string name)=>name!="" && name!="DIRECT" && name==rows.ElementAtOrDefault(175).Val("proxy") &&
             name==rows.ElementAtOrDefault(186).Val("proxy") && role(name)=="未知";
        Check(1,"AND","本机来源与游戏会话",direct,"独立过期未证，V2 禁用动态放行",
            IsGameRule);
        Check(20,"ProcessName","战雷主程序",direct,"仅作归类，不按名称放行",s=>s.Equals("aces.exe",StringComparison.OrdinalIgnoreCase));
        string[] nets=["127.0.0.0/8","192.168.0.0/16","10.0.0.0/8","172.16.0.0/12","fc00::/7"];
        for(int i=0;i<nets.Length;i++){
            string net=nets[i];
            Check(i+23,"IPCIDR",net,direct,"V2 数值地址分类覆盖，域名解析后的地址待验",x=>x==net);
        }
        Check(37,"DomainKeyword","OpenAI 关键词",dedicated,"V2 限定保护域边界，未复制相似名",x=>x=="openai");
        Check(176,"AND","下载程序与 GitHub 站点库","下载器","可信路径按需验证，V2 未授信真实进程",
            x=>x.StartsWith("((ProcessPath,",StringComparison.Ordinal) && x.Contains("aria2c.exe)",StringComparison.OrdinalIgnoreCase)
             && x.Replace(" ","").EndsWith("&&(GeoSite,github))",StringComparison.Ordinal));
        string[] sites=["gfw","google","youtube","telegram","twitter","github","openai","netflix","cn"];
        for(int i=0;i<sites.Length;i++){
            var site=sites[i];
            Check(i+177,"GeoSite",site,site switch{"cn"=>direct,"openai"=>dedicated,_=>general},
               "核对 V1 出口组，未独立证明地域库全量等价",s=>s==site);
        }
        Check(186,"GeoIP","CN 地址库",direct,"未重新解析真实目标，地域未知",x=>x=="cn");
        Check(187,"ProcessPath","下载器指定路径","下载器","只核对程序角色和组关联，不保存路径",
            x=>x.EndsWith(@"\aria2c.exe",StringComparison.OrdinalIgnoreCase));
        Check(188,"Match","最终兜底",general,"只有排除前序规则才判兜底，缺证则保留未知",x=>x=="");
        return results.ToArray();
    }
}
