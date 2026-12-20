namespace DshProxy.Runtime;

// A role is a hint or a reason to withhold game attribution. It never authenticates
// a listener or any connection, and an unfamiliar valid basename remains selectable.
public static class GameRoles
{
    const StringComparison Ignore=StringComparison.OrdinalIgnoreCase;
    static readonly string[] Launchers=[
        "launch","origin","eaapp","ea desktop","eadesktop","eabackgroundservice","upc","uplay",
        "ubisoftconnect","ubisoft connect","battle.net","battlenet","galaxyclient","goggalaxy",
        "riotclient","riotclientservices","riotclientux","leagueclient","leagueclientux","wegame",
        "tgp","tgp_daemon","epicwebhelper","xboxpcapp","hoyoplay","playnite","heroic","itchio"
    ];
    static readonly string[] Helpers=[
        "wallpaper32","wallpaper64","webwallpaper32","webwallpaper64","winrtutil32","winrtutil64",
        "vgc","vgtray","vanguard","start_protected_game","ace-guard","aceguard","gameguard"
    ];

    static bool Brand(string name,string stem,params ReadOnlySpan<string> suffixes){
        if(!name.StartsWith(stem,Ignore))return false;
        var rest=name.AsSpan(stem.Length);
        if(rest.IsEmpty||rest[0] is '-' or '.' or '_' or ' '||char.IsAsciiDigit(rest[0]))return true;
        foreach(var word in suffixes)if(rest.Equals(word,Ignore))return true;
        return false;
    }

    public static string Classify(string? imageName){
        if(imageName==null||!IsValidBasename(imageName))return "unknown";
        var n=imageName.EndsWith(".exe",Ignore)?imageName[..^4]:imageName;
        if(!IsValidBasename(n))return "unknown";
        if(Helpers.Contains(n,StringComparer.OrdinalIgnoreCase)||n.Contains("anticheat",Ignore)||
           n.Contains("anti-cheat",Ignore)||n.Contains("anti_cheat",Ignore)||n.StartsWith("beservice",Ignore)||
           n.StartsWith("battleye",Ignore)||n.StartsWith("xigncode",Ignore)||n.StartsWith("pnkbstr",Ignore)||
           Brand(n,"faceit","client"))return "helper";
        if(Is(n,"gameoverlayui")||Brand(n,"steam","client","cmd","errorreporter","service","launch",
            "launcher","tray","vr","webhelper","helper","overlay","updater"))return "steam";
        if(Brand(n,"uu","加速器","booster","game","speed","helper","service","launcher","client",
            "accelerator","updater","tray","agent","engine","drv"))return "uu";
        if(Brand(n,"codex","app","desktop","cli","helper")||Brand(n,"chatgpt","app","desktop","helper")||
           Brand(n,"openai","app","desktop","helper"))return "ai";
        if(Brand(n,"mihomo","core")||Brand(n,"dshproxy","helper")||Brand(n,"dsh-proxy")||
           Brand(n,"dsh_proxy")||Brand(n,"clash","verge","meta","forwindows"))return "proxy";
        if(n.EndsWith("updater",Ignore)||n.EndsWith("update",Ignore)||n.EndsWith("upgradetool",Ignore)||
           n.EndsWith("updatetool",Ignore)||n.EndsWith("hotfix",Ignore)||Brand(n,"patch","er","helper","tool")||
           Is(n,"gamepatch")||Is(n,"autopatcher")||n.EndsWith("-patcher",Ignore)||
           n.EndsWith("_patcher",Ignore)||n.EndsWith("gamepatcher",Ignore))return "updater";
        if(n.EndsWith("launcher",Ignore)||Launchers.Contains(n,StringComparer.OrdinalIgnoreCase))return "launcher";
        if(n.EndsWith("helper",Ignore))return "helper";
        return GameHints.Program(n)==GameId.None?"selected":"game";
    }

    static bool Is(string name,string value)=>name.Equals(value,Ignore);

    static bool IsValidBasename(string name)
    {
        if (string.IsNullOrWhiteSpace(name)) return false;
        if (char.IsWhiteSpace(name[0]) || char.IsWhiteSpace(name[^1])) return false;
        if (name.Length > 255) return false;
        if (name is "." or "..") return false;
        if (name.EndsWith('.')) return false;
        foreach (var c in name)
        {
            if (c < 0x20 || c == 0x7f) return false;
            if (c is '<' or '>' or ':' or '"' or '/' or '\\' or '|' or '?' or '*') return false;
        }
        return !IsReservedDeviceName(name);
    }

    static bool IsReservedDeviceName(string name)
    {
        int dot = name.IndexOf('.');
        var stem = (dot >= 0 ? name[..dot] : name).TrimEnd(' ');
        if (stem.Length == 0) return false;
        if (Is(stem, "CON") || Is(stem, "PRN") || Is(stem, "AUX") || Is(stem, "NUL")
            || Is(stem, "CONIN$") || Is(stem, "CONOUT$"))
            return true;
        if (stem.Length == 4)
        {
            char digit = stem[3];
            if (digit >= '1' && digit <= '9' && (Is(stem[..3], "COM") || Is(stem[..3], "LPT")))
                return true;
        }
        return false;
    }
}
