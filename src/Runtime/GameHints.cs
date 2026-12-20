namespace DshProxy.Runtime;

// Display labels, application names and translated rule text never decide attribution.
public enum GameId { None, WarThunder, MasterDuel, Horizon, Tarkov, RainbowSix, Kards, Limbus }

internal static class GameHints
{
    internal static GameId Program(string name)=>(name.EndsWith(".exe",StringComparison.OrdinalIgnoreCase)?name[..^4]:name).ToLowerInvariant() switch{
        "aces"=>GameId.WarThunder, "masterduel"=>GameId.MasterDuel,
        "forzahorizon6"=>GameId.Horizon,"escapefromtarkov"=>GameId.Tarkov,
        "rainbowsix" or "rainbowsix_dx11"=>GameId.RainbowSix,
        "kards" or "kards-win64-shipping"=>GameId.Kards,
        "limbuscompany"=>GameId.Limbus,_=>GameId.None
    };

    internal static GameId Service(string code)=>code switch{
        "WT" or "WT-AUTH"=>GameId.WarThunder,"MD"=>GameId.MasterDuel,
        "LIMBUS"=>GameId.Limbus,_=>GameId.None
    };

    internal static GameId Classify(string name,string code){
        var app=Program(name);
        // Only a hint. A known non-game business (AI, store, downloads, assets...)
        // takes priority even when the executable looks like a game.
        if(code is "?" or "DEFAULT")return app;
        var service=Service(code);
        if(name.Length==0||app==service)return service;
        return GameId.None;
    }

    internal static string Label(GameId kind)=>kind switch{
        GameId.WarThunder=>"战争雷霆",GameId.MasterDuel=>"游戏王 大师决斗",
        GameId.Horizon=>"极限竞速 地平线 6",GameId.Tarkov=>"逃离塔科夫",
        GameId.RainbowSix=>"彩虹六号",GameId.Kards=>"KARDS",GameId.Limbus=>"边狱巴士",_=>""
    };
}
