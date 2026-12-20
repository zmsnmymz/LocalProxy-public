using DshProxy.Runtime;
using Xunit;

namespace DshProxy.Specs;

public sealed class GameRolesTests
{
    static readonly string[] Roles =
        ["game", "selected", "launcher", "updater", "steam", "ai", "uu", "proxy", "helper", "unknown"];

    [Theory]
    [InlineData("aces.exe", "game")]
    [InlineData("ACES.EXE", "game")]
    [InlineData("masterduel.exe", "game")]
    [InlineData("MasterDuel.exe", "game")]
    [InlineData("forzahorizon6.exe", "game")]
    [InlineData("escapefromtarkov.exe", "game")]
    [InlineData("rainbowsix.exe", "game")]
    [InlineData("rainbowsix_dx11.exe", "game")]
    [InlineData("kards.exe", "game")]
    [InlineData("kards-win64-shipping.exe", "game")]
    [InlineData("limbuscompany.exe", "game")]
    [InlineData("kards", "game")]
    public void KnownGamesAndAliasesReturnGame(string input, string expected)
        => Assert.Equal(expected, GameRoles.Classify(input));

    [Theory]
    [InlineData("notepad.exe")]
    [InlineData("chrome.exe")]
    [InlineData("explorer.exe")]
    [InlineData("minecraft.exe")]
    [InlineData("fortnite.exe")]
    [InlineData("cs2.exe")]
    [InlineData("game.exe")]
    [InlineData("MyGame.exe")]
    [InlineData("mystery-tool.exe")]
    [InlineData("SteamWorldDig.exe")]
    [InlineData("VanguardChronicles.exe")]
    [InlineData("UuNetworkQuest.exe")]
    [InlineData("NewAdventure.exe")]
    [InlineData("xbox.exe")]
    [InlineData("originalgame.exe")]
    [InlineData("steamdeck.exe")]
    [InlineData("notsteam.exe")]
    [InlineData("patchnotes.exe")]
    [InlineData("patchwork.exe")]
    [InlineData("patchy.exe")]
    [InlineData("dispatcher.exe")]
    [InlineData("clashroyale.exe")]
    [InlineData("uuy.exe")]
    [InlineData("uuu.exe")]
    [InlineData("codexy.exe")]
    [InlineData("mihomox.exe")]
    public void OtherValidBasenamesReturnSelected(string input)
        => Assert.Equal("selected", GameRoles.Classify(input));

    [Theory]
    [InlineData("uplay.exe")]
    [InlineData("UbisoftConnect.exe")]
    [InlineData("EAApp.exe")]
    [InlineData("EADesktop.exe")]
    [InlineData("Battle.net.exe")]
    [InlineData("Battlenet.exe")]
    [InlineData("RiotClientServices.exe")]
    [InlineData("LeagueClientUx.exe")]
    [InlineData("WeGame.exe")]
    [InlineData("EpicGamesLauncher.exe")]
    [InlineData("GalaxyClient.exe")]
    [InlineData("origin.exe")]
    [InlineData("tgp_daemon.exe")]
    [InlineData("xboxpcapp.exe")]
    [InlineData("launcher.exe")]
    [InlineData("game_launcher.exe")]
    public void LaunchersReturnLauncher(string input)
        => Assert.Equal("launcher", GameRoles.Classify(input));

    [Theory]
    [InlineData("update.exe")]
    [InlineData("updater.exe")]
    [InlineData("GameUpdater.exe")]
    [InlineData("MyUpdateTool.exe")]
    [InlineData("patch.exe")]
    [InlineData("PatchHelper.exe")]
    [InlineData("GamePatch.exe")]
    [InlineData("AutoPatcher.exe")]
    [InlineData("Patcher.exe")]
    [InlineData("patch_1.exe")]
    [InlineData("hotfix.exe")]
    [InlineData("UpgradeTool.exe")]
    public void UpdatersAndPatchersReturnUpdater(string input)
        => Assert.Equal("updater", GameRoles.Classify(input));

    [Theory]
    [InlineData("steam.exe")]
    [InlineData("SteamWebHelper.exe")]
    [InlineData("steamservice.exe")]
    [InlineData("steamerrorreporter.exe")]
    [InlineData("steamlaunch.exe")]
    [InlineData("steamclient.exe")]
    [InlineData("steamtray.exe")]
    [InlineData("steamvr.exe")]
    [InlineData("steamcmd.exe")]
    [InlineData("gameoverlayui.exe")]
    [InlineData("steam_overlay.exe")]
    public void SteamClientsAndHelpersReturnSteam(string input)
        => Assert.Equal("steam", GameRoles.Classify(input));

    [Theory]
    [InlineData("codex.exe")]
    [InlineData("Codex-App.exe")]
    [InlineData("codex_cli.exe")]
    [InlineData("CodexDesktop.exe")]
    [InlineData("chatgpt.exe")]
    [InlineData("ChatGPT.exe")]
    [InlineData("chatgpt-helper.exe")]
    [InlineData("ChatGPT_Desktop.exe")]
    [InlineData("openai.exe")]
    public void AiClientsReturnAi(string input)
        => Assert.Equal("ai", GameRoles.Classify(input));

    [Theory]
    [InlineData("uu.exe")]
    [InlineData("UUBooster.exe")]
    [InlineData("uu_launcher.exe")]
    [InlineData("uugame.exe")]
    [InlineData("UUSpeed.exe")]
    [InlineData("uuhelper.exe")]
    [InlineData("uu.service.exe")]
    [InlineData("uu-1.exe")]
    [InlineData("uu加速器.exe")]
    public void UuClientsAndHelpersReturnUu(string input)
        => Assert.Equal("uu", GameRoles.Classify(input));

    [Theory]
    [InlineData("mihomo.exe")]
    [InlineData("Mihomo-Alpha.exe")]
    [InlineData("dshproxy.exe")]
    [InlineData("DshProxy.Helper.exe")]
    [InlineData("dsh-proxy.exe")]
    [InlineData("dsh_proxy_ui.exe")]
    [InlineData("clash.exe")]
    [InlineData("clash-verge.exe")]
    [InlineData("ClashForWindows.exe")]
    [InlineData("clash-meta.exe")]
    [InlineData("ClashVerge.exe")]
    public void ProxySeriesReturnProxy(string input)
        => Assert.Equal("proxy", GameRoles.Classify(input));

    [Theory]
    [InlineData("helper.exe")]
    [InlineData("GameHelper.exe")]
    [InlineData("EasyAntiCheat.exe")]
    [InlineData("BEService.exe")]
    [InlineData("BattlEye.exe")]
    [InlineData("xigncode3.exe")]
    [InlineData("PnkBstrA.exe")]
    [InlineData("FACEITClient.exe")]
    [InlineData("ace-guard.exe")]
    [InlineData("vgc.exe")]
    [InlineData("vgtray.exe")]
    [InlineData("start_protected_game.exe")]
    [InlineData("Vanguard.exe")]
    public void AntiCheatAndAuxiliaryHelpersReturnHelper(string input)
        => Assert.Equal("helper", GameRoles.Classify(input));

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("   ")]
    [InlineData("C:\\Windows\\game.exe")]
    [InlineData("C:/Games/game.exe")]
    [InlineData("..\\game.exe")]
    [InlineData("sub/game.exe")]
    [InlineData("game*.exe")]
    [InlineData("game?.exe")]
    [InlineData("game|bad.exe")]
    [InlineData("game\"bad.exe")]
    [InlineData("game<bad>.exe")]
    [InlineData("game:bad.exe")]
    [InlineData(" game.exe")]
    [InlineData("game.exe ")]
    [InlineData("game.")]
    [InlineData(".")]
    [InlineData("..")]
    [InlineData(".exe")]
    [InlineData("CON.exe")]
    [InlineData("nul.exe")]
    [InlineData("com1.exe")]
    [InlineData("LPT9.exe")]
    public void InvalidOrNonBasenameInputsReturnUnknown(string? input)
        => Assert.Equal("unknown", GameRoles.Classify(input));

    [Fact]
    public void ControlCharactersInInputReturnUnknown()
    {
        Assert.Equal("unknown", GameRoles.Classify("game" + '\0' + ".exe"));
        Assert.Equal("unknown", GameRoles.Classify("game\tbad.exe"));
        Assert.Equal("unknown", GameRoles.Classify("game\nbad.exe"));
        Assert.Equal("unknown", GameRoles.Classify("game\rbad.exe"));
    }

    [Theory]
    [InlineData("ACES.EXE", "game")]
    [InlineData("GAMELAUNCHER.EXE", "launcher")]
    [InlineData("MYUPDATER.EXE", "updater")]
    [InlineData("STEAMWEBHELPER.EXE", "steam")]
    [InlineData("CODEX-APP.EXE", "ai")]
    [InlineData("UUBOOSTER.EXE", "uu")]
    [InlineData("DSHPROXY.EXE", "proxy")]
    [InlineData("EASYANTICHEAT.EXE", "helper")]
    [InlineData("NOTEPAD.EXE", "selected")]
    [InlineData("CoDeX.ExE", "ai")]
    public void CaseIsIgnoredForEveryRole(string input, string expected)
        => Assert.Equal(expected, GameRoles.Classify(input));

    [Fact]
    public void ResultIsAlwaysAFixedRoleAndNeverTheOriginalName()
    {
        foreach (var input in new[] { "game.exe", "mystery-tool.exe", "steam.exe", "dshproxy.exe", "notepad.exe" })
        {
            var result = GameRoles.Classify(input);
            Assert.Contains(result, Roles);
            Assert.NotEqual(input, result);
        }
    }

    [Fact]
    public void OverlongOrBoundaryLengthNamesAreHandled()
    {
        Assert.Equal("unknown", GameRoles.Classify(new string('a', 256) + ".exe"));
        Assert.Equal("selected", GameRoles.Classify(new string('a', 251) + ".exe"));
    }
}
