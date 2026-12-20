namespace DshProxy.Core;

// These labels describe evidence, never automatic route selection or loss of connectivity.
public static class PathEvidence
{
    public const int RecentMs=60000,WaitMs=8000;
    public static string Probe(long? ageMs)=>ageMs switch{
        null or <0=>"unknown",<RecentMs=>"recent",_=>"stale"};
    public static string Traffic(long? responseAgeMs,long? waitMs,bool endedWithoutReply){
        if(responseAgeMs<0||waitMs<0)return "unknown";
        bool response=responseAgeMs<RecentMs;
        if(endedWithoutReply||waitMs>=WaitMs)return response?"mixed":"no_reply";
        return response?"response_seen":waitMs!=null?"waiting":responseAgeMs!=null?"idle":"unknown";
    }
    public static string Describe(string signal)=>signal switch{
        "mixed"=>"近期有回传，另有请求未收到回复",
        "response_seen"=>"近期收到应用回传",
        "no_reply"=>"有请求未收到回复，请检查应用和线路",
        "waiting"=>"已发送，等待回复",
        "idle"=>"暂无近期回传，可能处于空闲",
        _=>"暂无应用回传证据"
    };
}
