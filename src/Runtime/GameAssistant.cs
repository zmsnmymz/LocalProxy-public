using DshProxy.Core;
namespace DshProxy.Runtime;

public sealed record GameFact(string Name,string Value,string Source,string Stamp,string Detail,bool Supported=false);
public sealed record GameCard(string Title,string Summary,string Hint,GameFact[] Facts)
{
    public static bool FrameStale(LiveSample? sample,long? displayedAtMs=null)=>
        sample!=null && displayedAtMs is long now && (now<sample.StampMs || (ulong)now-(ulong)sample.StampMs>15000);
    public static LiveView? FreshView(LiveSample? sample,long? displayedAtMs=null)=>
        FrameStale(sample,displayedAtMs)?null:sample?.Snapshot;
    // Structured business evidence is deliberately separate from a PID-bound socket check.
    public static bool GameHint(Flow f)=>f.GameSignal!=GameId.None&&
        (f.Code is "?" or "DEFAULT" || f.GameSignal==GameHints.Service(f.Code));

    public static GameCard Overview(LiveSample? sample,long now){
        bool stale=FrameStale(sample,now);
        var proc=ProcessFact(sample,now,out _);
        var flows=FreshView(sample,now)?.Apps.Where(GameHint).ToArray()??[];
        int hits=flows.Where(f=>f.VerifiedGameBypass&&f.Code is "WT" or "WT-AUTH" or "MD" or "LIMBUS").Sum(f=>f.Count);
        int games=flows.Select(f=>f.GameSignal).Distinct().Count();
        var summary=stale?"样本已过期，等待刷新":games==0?"暂未看到游戏连接线索":$"发现 {games} 款游戏的连接线索";
        return new("游戏连接概览",summary,
            "新装或未列出的游戏也能按进程检查。同一游戏开了多个窗口时，按进程分别核对。",[
            proc,
            new("游戏规则",hits>0?$"{hits} 条命中":"未知","可见连接",hits>0?sample!.Sampled.ToString("HH:mm:ss"):"无记录",
                hits>0?"相关服务命中本机绕行规则，无法确认是哪一局游戏。":"没有足够证据。未看到的连接仍可能正常使用网络。",hits>0),
            new("UU 接管","未知","独立核对","无记录","程序已打开或端口已绑定，都不能说明游戏正在加速。")
        ]);
    }

    static GameFact ProcessFact(LiveSample? sample,long? displayedAtMs,out bool? detected){
        // A tray wake or a delayed refresh may render an old snapshot before the next response.
        bool stale=FrameStale(sample,displayedAtMs);
        var local=sample?.Local;
        detected=local?.UuDetected;
        string procTime=local?.Captured.ToString("HH:mm:ss")??"待采样";
        long elapsed=0;
        if(!stale && displayedAtMs is long shown && sample!=null)elapsed=shown-sample.StampMs;
        if(stale || (local!=null && sample!=null && (sample.Sampled<local.Captured ||
            (sample.Sampled-local.Captured).TotalMilliseconds+elapsed>65000)))detected=null;
        return new("UU 程序",detected switch{true=>"已打开",false=>"未发现",_=>"未知"},"本机进程",procTime,
            detected.HasValue?"进程快照约每分钟更新一次。":"进程信息缺失或采样已过期。",detected==true);
    }

    // Legacy single-title API for offline callers. The live page uses Overview.
    public static GameCard FromSample(LiveSample? sample,long? displayedAtMs=null){
        bool stale=FrameStale(sample,displayedAtMs);
        var proc=ProcessFact(sample,displayedAtMs,out var detected);
        string at=sample?.Sampled.ToString("HH:mm:ss")??"待采样";
        var view=FreshView(sample,displayedAtMs);
        // Only the exact verified game rule plus a single DIRECT chain and a WT business match is attributed to WT.
        // A process hint on protected traffic, and a global game count, do not qualify.
        int hits=view?.Apps.Where(x=>x.VerifiedGameBypass && x.GameSignal==GameId.WarThunder && x.Code is "WT" or "WT-AUTH").Sum(x=>x.Count)??0;
        var bypass=hits>0;
        var summary=detected==true?"UU 已打开，无法确认战雷是否加速":
            detected==false?"采样时未发现 UU，战雷加速状态未知":"暂时无法确认 UU 或战雷的加速状态";
        string hint=stale?"上次样本已过期。等待刷新后再查看，现有网络连接不受影响。":bypass?"看到了战雷相关目标的本机绕行。是否由 UU 接手，请在 UU 中核对。":
            "只显示本机能看到的证据。请在 UU 中查看当前游戏和线路。";
        return new("战争雷霆",summary,hint,[
            proc,
            new("加速线索","未知","游戏与线路","无记录","缺少与本局对应的近期线路信息。"),
            new("本机绕行",bypass?$"{hits} 条命中":"未知","可见连接",at,
                bypass?"战雷相关目标命中游戏绕行规则，无法确认对局。":
                view==null?"暂时没有可用的连接样本。":view.GameSignals>0?"有游戏规则命中，无法核实属于战雷。":"未看到匹配记录，直连流量可能不可见。",bypass),
            new("UU 接管","未知","独立核对","无记录","没有来自加速器的接管确认。")
        ]);
    }
}

// Time advances by action, never by wall clock. No timer, no access to the live reader.
public sealed class GamePlayback : IClock
{
    readonly GameScript script=new();
    readonly Sessions sessions;
    public GamePlayback()=>sessions=new(this);
    public long Seconds=>script.Current.At;
    public Lease Current=>sessions.Current;
    public Observation State=>script.Current;
    public void Apply(GameAction action)=>sessions.Observe(script.Apply(action));
    public GameCard Describe(){
        var o=State;var l=Current;string at=$"+{o.At} 秒";
        bool exited=o.State==UuState.Exited;
        bool active=UuConfidence.Assess(!exited,false,o,Seconds,o.Gen,o.Game,o.Node,true,false).Possible;
        bool candidate=active && o.Relays is [var relay] && GameScope.Propose(l,Seconds,
            new(l.Identity,o.Gen,o.Game,o.Verified,Entry.Explicit,relay));
        string game=o.Game=="MD"?"游戏王 大师决斗":"战争雷霆";
        string title=active?game+"   ·   节点 "+o.Node:exited||o.State==UuState.Stopped?"游戏助手":"战争雷霆";
        string summary=o.State switch {
            UuState.Exited=>"模拟管理程序已退出，旧连接仍可能继续",
            UuState.Stopped=>"已取消模拟，本次游戏和临时地址已清空",
            UuState.Active when active=>"有加速线索，仍无法确认 UU 接管",
            _=>"UU 已打开，无法确认战雷是否加速"
        };
        var hint=exited?"模拟许可已清空。实测中旧规则仍可能影响新连接，真实放行保持关闭。":
            active?"每次切换都会清除上一项模拟选择。真实网络保持原样。":
            "每次操作推进一秒。不会打开游戏、启动 UU 或更改网络。";
        return new(title,summary,hint,[
            new("UU 程序",exited?"未知":"已打开","模拟进程",at,exited?"管理程序已退出，无法确认 UU 是否还在运行。":"仅打开程序不能确认已加速。",!exited),
            new("加速线索",active?"有效":"无","模拟会话",at,active?game+"，节点 "+o.Node+"。":"没有正在加速的模拟游戏。",active),
            new("本机绕行","未知","规则推演",at,candidate?"仅本局指定地址符合条件，未更改线路。":"没有临时许可，保留原有静态规则。"),
            new("UU 接管","未知","独立核对",at,"模拟回放没有真实接管回执。")
        ]);
    }
}
