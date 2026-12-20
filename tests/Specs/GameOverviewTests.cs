using DshProxy.Runtime;
using Xunit;

namespace DshProxy.Specs;

public sealed class GameOverviewTests
{
    static Flow Hint(string code,string process,int count=1)=>new("same caption","translated","route","label","",Difference.Insufficient,count){
        Code=code,Game=GameHints.Classify(process,code),VerifiedGameBypass=true
    };
    static LiveSample Frame(params Flow[] rows)=>new(DateTimeOffset.UnixEpoch,"",false,null,null,
        new(rows,[],[],[],0,0,0,0,90),null,"",null){StampMs=100};

    [Fact] public void UsesStructuredIdsDespiteIdenticalLabelsAndIgnoresProtectedTraffic(){
        var sample=Frame(Hint("MD","masterduel.exe",2),Hint("WT-AUTH","aces.exe"),Hint("WT",""),
            Hint("LIMBUS","limbuscompany.exe",3),Hint("AI","aces.exe",27),
            Hint("WT","masterduel.exe"),Hint("WT","steam.exe"),Hint("MD-ASSET","masterduel.exe"));
        var report=GameCard.Overview(sample,100);
        Assert.Contains("3 款",report.Summary);
        Assert.Equal("7 条命中",report.Facts[1].Value);
        Assert.Equal("未知",report.Facts[2].Value);
        Assert.DoesNotContain("战雷",report.Summary);
        Assert.DoesNotContain("战雷",report.Hint);
        Assert.All(GameCard.Overview(sample,15101).Facts,x=>Assert.False(x.Supported));
        Assert.All(GameCard.Overview(sample,99).Facts,x=>Assert.False(x.Supported));
    }

    [Theory]
    [InlineData("wallpaper32.exe")]
    [InlineData("wallpaper64.exe")]
    [InlineData("webwallpaper32.exe")]
    [InlineData("webwallpaper64.exe")]
    [InlineData("winrtutil32.exe")]
    [InlineData("winrtutil64.exe")]
    [InlineData("steam.exe")]
    [InlineData("launcher.exe")]
    [InlineData("updater.exe")]
    [InlineData("codex.exe")]
    [InlineData("uu.exe")]
    [InlineData("chatgpt.exe")]
    public void AncillaryProcessesEvenOnKnownGameServiceAreNeverGames(string name){
        Assert.DoesNotContain(GameRoles.Classify(name),new[]{"game","selected"});
        Assert.False(GameCard.GameHint(Hint("WT",name)));
        Assert.False(GameCard.GameHint(Hint("MD",name)));
        Assert.False(GameCard.GameHint(Hint("DEFAULT",name)));
    }

    [Theory]
    [InlineData("aces.exe",GameId.WarThunder)]
    [InlineData("masterduel.exe",GameId.MasterDuel)]
    [InlineData("forzahorizon6.exe",GameId.Horizon)]
    [InlineData("escapefromtarkov.exe",GameId.Tarkov)]
    [InlineData("rainbowsix_dx11.exe",GameId.RainbowSix)]
    [InlineData("Kards-Win64-Shipping.exe",GameId.Kards)]
    [InlineData("LimbusCompany.exe",GameId.Limbus)]
    public void ProgramHintCanPopulateListButCannotProveABypass(string exe,GameId kind){
        var row=Hint("?",exe);
        Assert.Equal(kind,row.GameSignal);
        Assert.True(GameCard.GameHint(row));
        var card=GameCard.Overview(Frame(row),101);
        Assert.Contains("1 款",card.Summary);
        Assert.All(card.Facts,f=>Assert.False(f.Supported));
    }

    [Fact]
    public void MissingGameEvidenceStaysUnknownEvenWithGlobalHits(){
        var card=GameCard.Overview(Frame(Hint("STORE","aces.exe"),Hint("AI","masterduel.exe")),100);
        Assert.All(card.Facts,f=>Assert.False(f.Supported));
        Assert.Equal("未知",card.Facts[1].Value);
        Assert.DoesNotContain("战争雷霆",card.Title);
    }
}
